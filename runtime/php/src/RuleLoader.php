<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield;

use Klyvex\Shield\Exception\InvalidRuleException;

/**
 * Loads and fail-closed validates deterministic runtime rules against
 * specification/rule.schema.json and safe runtime execution bounds.
 */
final class RuleLoader
{
    public const MAX_THRESHOLD = 10000;
    public const MAX_WINDOW_SECONDS = 86400;

    /** @var list<string> */
    private const ALLOWED_TOP_LEVEL_KEYS = [
        'schema_version',
        'id',
        'version',
        'name',
        'description',
        'category',
        'scope',
        'languages',
        'frameworks',
        'severity',
        'default_confidence',
        'required_evidence',
        'conditions',
        'exclusions',
        'risk_contribution',
        'remediation',
        'false_positive_notes',
        'references',
        'enabled_by_default',
        'experimental',
    ];

    /** @var list<string> */
    private const REQUIRED_KEYS = [
        'schema_version',
        'id',
        'version',
        'name',
        'category',
        'scope',
        'severity',
        'default_confidence',
        'required_evidence',
        'conditions',
        'remediation',
    ];

    /** @var list<string> */
    private const ALLOWED_SCOPES = ['codeguard', 'runtime'];

    /** @var list<string> */
    private const ALLOWED_SEVERITIES = ['informational', 'low', 'medium', 'high', 'critical'];

    /** @var list<string> */
    private const ALLOWED_CONFIDENCES = ['confirmed', 'likely', 'possible', 'requires_review'];

    /** @var list<string> */
    private const ALLOWED_CORRELATION_KEYS = [
        'source_key',
        'account_key',
        'session_key',
        'route',
        'application_id',
    ];

    /** @var list<string> */
    private const ALLOWED_MODES = ['threshold', 'session_anomaly', 'distinct_target_threshold'];

    public static function defaultRulesPath(): string
    {
        return dirname(__DIR__) . DIRECTORY_SEPARATOR . 'rules' . DIRECTORY_SEPARATOR . 'default_rules.json';
    }

    /**
     * Load and validate rules from a JSON file path (fail closed on any defect).
     *
     * @return list<array<string, mixed>>
     */
    public function loadFile(string $path): array
    {
        if ($path === '' || str_contains($path, "\0")) {
            throw new InvalidRuleException('Rule file path is empty or contains NUL bytes.');
        }
        if (is_link($path)) {
            throw new InvalidRuleException('Rule file path must not be a symbolic link.');
        }
        if (!is_file($path) || !is_readable($path)) {
            throw new InvalidRuleException(sprintf('Rule file is missing or unreadable: %s', $path));
        }

        $contents = file_get_contents($path);
        if ($contents === false) {
            throw new InvalidRuleException(sprintf('Failed to read rule file: %s', $path));
        }

        try {
            $decoded = json_decode($contents, true, 32, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new InvalidRuleException('Malformed JSON in rule file: ' . $e->getMessage(), 0, $e);
        }

        if (!is_array($decoded)) {
            throw new InvalidRuleException('Rule file root must be a JSON array of rule objects or an object with a "rules" array.');
        }

        if (!array_is_list($decoded)) {
            if (!isset($decoded['rules']) || !is_array($decoded['rules']) || !array_is_list($decoded['rules'])) {
                throw new InvalidRuleException('Rule file object must contain a "rules" list.');
            }
            $decoded = $decoded['rules'];
        }

        return $this->loadFromArray($decoded);
    }

    /**
     * Validate an array of rule definitions fail-closed.
     *
     * @param array<mixed> $rawRules
     * @return list<array<string, mixed>>
     */
    public function loadFromArray(array $rawRules): array
    {
        if (!array_is_list($rawRules)) {
            throw new InvalidRuleException('Rules collection must be a list of rule objects.');
        }

        $validated = [];
        $seenIds = [];

        foreach ($rawRules as $index => $rule) {
            if (!is_array($rule) || array_is_list($rule)) {
                throw new InvalidRuleException(sprintf('Rule at index %d must be an object.', $index));
            }
            $cleanRule = $this->validateRule($rule, $index);
            $id = (string) $cleanRule['id'];
            if (isset($seenIds[$id])) {
                throw new InvalidRuleException(sprintf('Duplicate rule id "%s".', $id));
            }
            $seenIds[$id] = true;
            $validated[] = $cleanRule;
        }

        return $validated;
    }

    /**
     * Apply safe bounded tuning overrides (threshold, window_seconds, enabled_by_default)
     * keyed by rule ID.
     *
     * @param list<array<string, mixed>> $rules
     * @param array<string, array<string, mixed>> $overrides
     * @return list<array<string, mixed>>
     */
    public function applyTuning(array $rules, array $overrides): array
    {
        if ($overrides === []) {
            return $rules;
        }

        $knownIds = [];
        foreach ($rules as $rule) {
            $knownIds[(string) $rule['id']] = true;
        }
        foreach (array_keys($overrides) as $ruleId) {
            if (!is_string($ruleId) || !isset($knownIds[$ruleId])) {
                throw new InvalidRuleException(sprintf('Cannot apply tuning to unknown rule id "%s".', (string) $ruleId));
            }
        }

        $tuned = [];
        foreach ($rules as $idx => $rule) {
            $id = (string) $rule['id'];
            if (isset($overrides[$id])) {
                $override = $overrides[$id];
                if (!is_array($override)) {
                    throw new InvalidRuleException(sprintf('Tuning override for "%s" must be an object.', $id));
                }
                foreach ($override as $k => $v) {
                    if ($k === 'threshold' || $k === 'window_seconds' || $k === 'rotation_grace_seconds') {
                        $rule['conditions'][$k] = $v;
                    } elseif ($k === 'enabled_by_default') {
                        $rule['enabled_by_default'] = $v;
                    } elseif ($k === 'risk_contribution') {
                        $rule['risk_contribution'] = $v;
                    } else {
                        throw new InvalidRuleException(sprintf('Unsupported tuning key "%s" for rule "%s".', (string) $k, $id));
                    }
                }
                $rule = $this->validateRule($rule, $idx);
            }
            $tuned[] = $rule;
        }

        return $tuned;
    }

    /**
     * @param array<string, mixed> $rule
     * @return array<string, mixed>
     */
    private function validateRule(array $rule, int $index): array
    {
        foreach (array_keys($rule) as $key) {
            if (!is_string($key) || !in_array($key, self::ALLOWED_TOP_LEVEL_KEYS, true)) {
                throw new InvalidRuleException(
                    sprintf('Rule at index %d contains disallowed property "%s".', $index, (string) $key)
                );
            }
        }

        foreach (self::REQUIRED_KEYS as $req) {
            if (!array_key_exists($req, $rule)) {
                throw new InvalidRuleException(
                    sprintf('Rule at index %d is missing required property "%s".', $index, $req)
                );
            }
        }

        if (!is_string($rule['schema_version']) || preg_match('/^[0-9]+\.[0-9]+\.[0-9]+$/', $rule['schema_version']) !== 1) {
            throw new InvalidRuleException(sprintf('Rule at index %d has invalid schema_version.', $index));
        }

        if (!is_string($rule['id']) || preg_match('/^KLY-[A-Z0-9]+-[0-9]{3}$/', $rule['id']) !== 1) {
            throw new InvalidRuleException(sprintf('Rule at index %d has invalid id format.', $index));
        }

        $id = $rule['id'];

        foreach (['version', 'name', 'category', 'remediation'] as $strField) {
            if (!is_string($rule[$strField]) || trim($rule[$strField]) === '') {
                throw new InvalidRuleException(sprintf('Rule "%s" property "%s" must be a non-empty string.', $id, $strField));
            }
        }

        if (array_key_exists('description', $rule) && !is_string($rule['description'])) {
            throw new InvalidRuleException(sprintf('Rule "%s" description must be a string.', $id));
        }

        $this->assertUniqueStringList($rule['scope'], 'scope', $id, 1, self::ALLOWED_SCOPES);
        if (!in_array('runtime', $rule['scope'], true)) {
            throw new InvalidRuleException(sprintf('Rule "%s" must include "runtime" in scope.', $id));
        }

        if (!is_string($rule['severity']) || !in_array($rule['severity'], self::ALLOWED_SEVERITIES, true)) {
            throw new InvalidRuleException(sprintf('Rule "%s" has invalid severity.', $id));
        }

        if (!is_string($rule['default_confidence']) || !in_array($rule['default_confidence'], self::ALLOWED_CONFIDENCES, true)) {
            throw new InvalidRuleException(sprintf('Rule "%s" has invalid default_confidence.', $id));
        }

        $this->assertUniqueStringList($rule['required_evidence'], 'required_evidence', $id, 0, null);

        foreach (['languages', 'frameworks'] as $optUniqueList) {
            if (array_key_exists($optUniqueList, $rule)) {
                $this->assertUniqueStringList($rule[$optUniqueList], $optUniqueList, $id, 0, null);
            }
        }

        foreach (['false_positive_notes', 'references'] as $optList) {
            if (array_key_exists($optList, $rule)) {
                if (!is_array($rule[$optList]) || !array_is_list($rule[$optList])) {
                    throw new InvalidRuleException(sprintf('Rule "%s" property "%s" must be an array of strings.', $id, $optList));
                }
                foreach ($rule[$optList] as $item) {
                    if (!is_string($item)) {
                        throw new InvalidRuleException(sprintf('Rule "%s" property "%s" must contain only strings.', $id, $optList));
                    }
                }
            }
        }

        if (array_key_exists('exclusions', $rule)) {
            if (!is_array($rule['exclusions']) || !array_is_list($rule['exclusions'])) {
                throw new InvalidRuleException(sprintf('Rule "%s" exclusions must be an array of objects.', $id));
            }
            foreach ($rule['exclusions'] as $excl) {
                if (!is_array($excl) || ($excl !== [] && array_is_list($excl))) {
                    throw new InvalidRuleException(sprintf('Rule "%s" exclusions items must be objects.', $id));
                }
            }
        }

        if (array_key_exists('risk_contribution', $rule) && $rule['risk_contribution'] !== null) {
            if ((!is_int($rule['risk_contribution']) && !is_float($rule['risk_contribution']))
                || !is_finite((float) $rule['risk_contribution'])
                || $rule['risk_contribution'] < 0
            ) {
                throw new InvalidRuleException(sprintf('Rule "%s" risk_contribution must be a non-negative number or null.', $id));
            }
        }

        foreach (['enabled_by_default', 'experimental'] as $boolKey) {
            if (array_key_exists($boolKey, $rule) && !is_bool($rule[$boolKey])) {
                throw new InvalidRuleException(sprintf('Rule "%s" property "%s" must be a boolean.', $id, $boolKey));
            }
        }

        $this->validateConditions($rule['conditions'], $id);

        return $rule;
    }

    private function validateConditions(mixed $conditions, string $ruleId): void
    {
        if (!is_array($conditions) || $conditions === [] || array_is_list($conditions)) {
            throw new InvalidRuleException(sprintf('Rule "%s" conditions must be a non-empty object.', $ruleId));
        }

        if (!isset($conditions['event_types']) || !is_array($conditions['event_types']) || !array_is_list($conditions['event_types']) || $conditions['event_types'] === []) {
            throw new InvalidRuleException(sprintf('Rule "%s" conditions.event_types must be a non-empty list.', $ruleId));
        }
        foreach ($conditions['event_types'] as $et) {
            if (!is_string($et) || !in_array($et, EventNormalizer::ALLOWED_EVENT_TYPES, true)) {
                throw new InvalidRuleException(sprintf('Rule "%s" references invalid event_type "%s".', $ruleId, (string) $et));
            }
        }

        if (!isset($conditions['correlation_keys']) || !is_array($conditions['correlation_keys']) || !array_is_list($conditions['correlation_keys']) || $conditions['correlation_keys'] === []) {
            throw new InvalidRuleException(sprintf('Rule "%s" conditions.correlation_keys must be a non-empty list.', $ruleId));
        }
        foreach ($conditions['correlation_keys'] as $ck) {
            if (!is_string($ck) || !in_array($ck, self::ALLOWED_CORRELATION_KEYS, true)) {
                throw new InvalidRuleException(sprintf('Rule "%s" references unsupported correlation key "%s".', $ruleId, (string) $ck));
            }
        }

        $mode = $conditions['mode'] ?? 'threshold';
        if (!is_string($mode) || !in_array($mode, self::ALLOWED_MODES, true)) {
            throw new InvalidRuleException(sprintf('Rule "%s" has unsupported conditions.mode "%s".', $ruleId, (string) $mode));
        }

        if (!isset($conditions['threshold']) || !is_int($conditions['threshold']) || $conditions['threshold'] < 1 || $conditions['threshold'] > self::MAX_THRESHOLD) {
            throw new InvalidRuleException(
                sprintf('Rule "%s" conditions.threshold must be an integer between 1 and %d.', $ruleId, self::MAX_THRESHOLD)
            );
        }

        if (!isset($conditions['window_seconds']) || !is_int($conditions['window_seconds']) || $conditions['window_seconds'] < 1 || $conditions['window_seconds'] > self::MAX_WINDOW_SECONDS) {
            throw new InvalidRuleException(
                sprintf('Rule "%s" conditions.window_seconds must be an integer between 1 and %d.', $ruleId, self::MAX_WINDOW_SECONDS)
            );
        }

        if (isset($conditions['rotation_grace_seconds'])) {
            if (!is_int($conditions['rotation_grace_seconds']) || $conditions['rotation_grace_seconds'] < 0 || $conditions['rotation_grace_seconds'] > self::MAX_WINDOW_SECONDS) {
                throw new InvalidRuleException(
                    sprintf('Rule "%s" conditions.rotation_grace_seconds must be an integer between 0 and %d.', $ruleId, self::MAX_WINDOW_SECONDS)
                );
            }
        }

        if (isset($conditions['classification']) && (!is_string($conditions['classification']) || trim($conditions['classification']) === '')) {
            throw new InvalidRuleException(sprintf('Rule "%s" conditions.classification must be a non-empty string.', $ruleId));
        }

        if ($mode === 'distinct_target_threshold') {
            if (!isset($conditions['distinct_feature']) || !is_string($conditions['distinct_feature']) || trim($conditions['distinct_feature']) === '') {
                throw new InvalidRuleException(sprintf('Rule "%s" distinct_target_threshold requires a non-empty conditions.distinct_feature.', $ruleId));
            }
        } elseif (isset($conditions['distinct_feature']) && (!is_string($conditions['distinct_feature']) || trim($conditions['distinct_feature']) === '')) {
            throw new InvalidRuleException(sprintf('Rule "%s" conditions.distinct_feature must be a non-empty string.', $ruleId));
        }

        if (isset($conditions['required_status_class']) && (!is_string($conditions['required_status_class']) || preg_match('/^[1-5]xx$/', $conditions['required_status_class']) !== 1)) {
            throw new InvalidRuleException(sprintf('Rule "%s" conditions.required_status_class must match ^[1-5]xx$.', $ruleId));
        }

        if (isset($conditions['require_feature_false']) && (!is_string($conditions['require_feature_false']) || trim($conditions['require_feature_false']) === '')) {
            throw new InvalidRuleException(sprintf('Rule "%s" conditions.require_feature_false must be a non-empty string.', $ruleId));
        }

        foreach (['required_methods', 'route_prefixes'] as $listOpt) {
            if (isset($conditions[$listOpt])) {
                $this->assertUniqueStringList($conditions[$listOpt], 'conditions.' . $listOpt, $ruleId, 1, null);
            }
        }
    }

    /**
     * @param list<string>|null $allowedValues
     */
    private function assertUniqueStringList(mixed $value, string $field, string $ruleId, int $minItems, ?array $allowedValues): void
    {
        if (!is_array($value) || !array_is_list($value)) {
            throw new InvalidRuleException(sprintf('Rule "%s" property "%s" must be a list.', $ruleId, $field));
        }
        if (count($value) < $minItems) {
            throw new InvalidRuleException(sprintf('Rule "%s" property "%s" must contain at least %d item(s).', $ruleId, $field, $minItems));
        }
        $seen = [];
        foreach ($value as $item) {
            if (!is_string($item) || $item === '') {
                throw new InvalidRuleException(sprintf('Rule "%s" property "%s" must contain non-empty strings.', $ruleId, $field));
            }
            if ($allowedValues !== null && !in_array($item, $allowedValues, true)) {
                throw new InvalidRuleException(sprintf('Rule "%s" property "%s" contains invalid value "%s".', $ruleId, $field, $item));
            }
            if (isset($seen[$item])) {
                throw new InvalidRuleException(sprintf('Rule "%s" property "%s" must contain unique items.', $ruleId, $field));
            }
            $seen[$item] = true;
        }
    }
}
