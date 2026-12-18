<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield;

use Klyvex\Shield\Exception\ShieldException;

/**
 * Bounded sliding-window correlation engine with strict memory caps
 * and deterministic rule evaluation.
 */
final class CorrelationEngine
{
    public const HARD_MAX_KEYS_PER_RULE = 100000;
    public const HARD_MAX_EVENTS_PER_BUCKET = 1000;
    public const HARD_MAX_TRACKED_SESSIONS = 100000;

    /** @var list<array<string, mixed>> */
    private array $rules;

    private int $maxKeysPerRule;
    private int $maxEventsPerBucket;
    private int $maxTrackedSessions;

    /**
     * Sliding-window buckets indexed by [ruleId][bucketKey] => list<array{ts: int, event_id: string}>.
     * PHP preserves insertion order on arrays; moving a touched key to the end implements O(1) LRU.
     *
     * @var array<string, array<string, list<array{ts: int, event_id: string}>>>
     */
    private array $buckets = [];

    /**
     * Tracked session lifecycle state indexed by [appId|sessionKey] => array<string, mixed>.
     *
     * @var array<string, array<string, mixed>>
     */
    private array $sessions = [];

    /**
     * @param list<array<string, mixed>> $rules Validated runtime rules
     */
    public function __construct(
        array $rules,
        int $maxKeysPerRule = 1000,
        int $maxEventsPerBucket = 100,
        int $maxTrackedSessions = 1000
    ) {
        if ($maxKeysPerRule < 1 || $maxKeysPerRule > self::HARD_MAX_KEYS_PER_RULE) {
            throw new ShieldException(
                sprintf('maxKeysPerRule must be between 1 and %d.', self::HARD_MAX_KEYS_PER_RULE)
            );
        }
        if ($maxEventsPerBucket < 1 || $maxEventsPerBucket > self::HARD_MAX_EVENTS_PER_BUCKET) {
            throw new ShieldException(
                sprintf('maxEventsPerBucket must be between 1 and %d.', self::HARD_MAX_EVENTS_PER_BUCKET)
            );
        }
        if ($maxTrackedSessions < 1 || $maxTrackedSessions > self::HARD_MAX_TRACKED_SESSIONS) {
            throw new ShieldException(
                sprintf('maxTrackedSessions must be between 1 and %d.', self::HARD_MAX_TRACKED_SESSIONS)
            );
        }

        $this->rules = $rules;
        $this->maxKeysPerRule = $maxKeysPerRule;
        $this->maxEventsPerBucket = $maxEventsPerBucket;
        $this->maxTrackedSessions = $maxTrackedSessions;
    }

    /**
     * Evaluate a normalized event against all enabled runtime rules and update bounded state.
     *
     * @param array<string, mixed> $event
     * @return list<array<string, mixed>> Deterministic rule match records
     */
    public function evaluate(array $event): array
    {
        $nowTs = EventNormalizer::parseTimestampToUnix((string) $event['occurred_at']);
        $eventType = (string) $event['event_type'];

        $matches = [];
        foreach ($this->rules as $rule) {
            if (($rule['enabled_by_default'] ?? false) !== true) {
                continue;
            }
            $conditions = $rule['conditions'];
            if (!in_array($eventType, $conditions['event_types'], true)) {
                continue;
            }

            $mode = (string) ($conditions['mode'] ?? 'threshold');
            if ($mode === 'session_anomaly') {
                $match = $this->evaluateSessionAnomalyRule($rule, $event, $nowTs);
            } elseif ($mode === 'distinct_target_threshold') {
                $match = $this->evaluateDistinctTargetRule($rule, $event, $nowTs);
            } else {
                $match = $this->evaluateThresholdRule($rule, $event, $nowTs);
            }

            if ($match !== null) {
                $matches[] = $match;
            }
        }

        return $matches;
    }

    /**
     * Return bounded state statistics for diagnostics and regression testing.
     *
     * @return array{rules_loaded: int, tracked_keys_by_rule: array<string, int>, total_tracked_keys: int, total_tracked_events: int, tracked_sessions: int, limits: array<string, int>}
     */
    public function getStats(): array
    {
        $keysByRule = [];
        $totalKeys = 0;
        $totalEvents = 0;

        foreach ($this->buckets as $ruleId => $ruleBuckets) {
            $countKeys = count($ruleBuckets);
            $keysByRule[$ruleId] = $countKeys;
            $totalKeys += $countKeys;
            foreach ($ruleBuckets as $entries) {
                $totalEvents += count($entries);
            }
        }

        return [
            'rules_loaded' => count($this->rules),
            'tracked_keys_by_rule' => $keysByRule,
            'total_tracked_keys' => $totalKeys,
            'total_tracked_events' => $totalEvents,
            'tracked_sessions' => count($this->sessions),
            'limits' => [
                'max_keys_per_rule' => $this->maxKeysPerRule,
                'max_events_per_bucket' => $this->maxEventsPerBucket,
                'max_tracked_sessions' => $this->maxTrackedSessions,
            ],
        ];
    }

    private function matchesEventFilters(array $conditions, array $event): bool
    {
        if (isset($conditions['required_status_class'])) {
            if (($event['status_class'] ?? null) !== $conditions['required_status_class']) {
                return false;
            }
        }
        if (isset($conditions['required_methods']) && is_array($conditions['required_methods'])) {
            $method = is_string($event['method'] ?? null) ? strtoupper($event['method']) : '';
            if (!in_array($method, $conditions['required_methods'], true)) {
                return false;
            }
        }
        if (isset($conditions['route_prefixes']) && is_array($conditions['route_prefixes'])) {
            $route = $event['route'] ?? null;
            if (!is_string($route) || $route === '') {
                return false;
            }
            $matchedPrefix = false;
            foreach ($conditions['route_prefixes'] as $prefix) {
                if (is_string($prefix) && str_starts_with($route, $prefix)) {
                    $matchedPrefix = true;
                    break;
                }
            }
            if (!$matchedPrefix) {
                return false;
            }
        }
        if (isset($conditions['require_feature_false'])) {
            $featName = (string) $conditions['require_feature_false'];
            $features = is_array($event['features'] ?? null) ? $event['features'] : [];
            if (($features[$featName] ?? null) !== false) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param array<string, mixed> $rule
     * @param array<string, mixed> $event
     * @return array<string, mixed>|null
     */
    private function evaluateThresholdRule(array $rule, array $event, int $nowTs): ?array
    {
        $conditions = $rule['conditions'];
        if (!$this->matchesEventFilters($conditions, $event)) {
            return null;
        }
        $ruleId = (string) $rule['id'];
        $threshold = (int) $conditions['threshold'];
        $windowSeconds = (int) $conditions['window_seconds'];
        $correlationKeys = $conditions['correlation_keys'];
        $appId = (string) $event['application_id'];
        $eventId = (string) $event['event_id'];

        $bestMatch = null;

        foreach ($correlationKeys as $keyType) {
            $keyValue = $event[$keyType] ?? null;
            if (!is_string($keyValue) || $keyValue === '') {
                continue;
            }

            $bucketKey = $appId . '|' . $keyType . ':' . $keyValue;
            $entries = $this->recordInBucket($ruleId, $bucketKey, $nowTs, $eventId, $windowSeconds);
            $count = count($entries);

            if ($count >= $threshold) {
                if ($bestMatch === null || $count > $bestMatch['count']) {
                    $evidenceRefs = $this->entriesToEvidenceRefs($entries);
                    $bestMatch = [
                        'rule' => $rule,
                        'rule_id' => $ruleId,
                        'rule_version' => (string) $rule['version'],
                        'classification' => (string) ($conditions['classification'] ?? $rule['category']),
                        'correlation_key_type' => $keyType,
                        'correlation_key_value' => $keyValue,
                        'count' => $count,
                        'threshold' => $threshold,
                        'window_seconds' => $windowSeconds,
                        'evidence_refs' => $evidenceRefs,
                        'trigger_mode' => 'threshold',
                        'reason' => sprintf(
                            'Rule %s (v%s) matched: %d %s events for %s within %ds window (threshold: %d).',
                            $ruleId,
                            (string) $rule['version'],
                            $count,
                            (string) $event['event_type'],
                            $keyType,
                            $windowSeconds,
                            $threshold
                        ),
                    ];
                }
            }
        }

        return $bestMatch;
    }

    /**
     * Deterministic session anomaly detection (KLY-RT-005):
     * 1. Rapid session.invalidated bursts exceeding threshold within window_seconds.
     * 2. Missing session rotation after authentication when a pre-existing session_key is reused
     *    without an intervening session.rotated event, or when features.session_rotated === false.
     *
     * @param array<string, mixed> $rule
     * @param array<string, mixed> $event
     * @return array<string, mixed>|null
     */
    private function evaluateSessionAnomalyRule(array $rule, array $event, int $nowTs): ?array
    {
        $ruleId = (string) $rule['id'];
        $conditions = $rule['conditions'];
        $threshold = (int) $conditions['threshold'];
        $windowSeconds = (int) $conditions['window_seconds'];
        $eventType = (string) $event['event_type'];
        $appId = (string) $event['application_id'];
        $eventId = (string) $event['event_id'];
        $sessionKey = is_string($event['session_key'] ?? null) && $event['session_key'] !== ''
            ? $event['session_key']
            : null;
        $features = is_array($event['features'] ?? null) ? $event['features'] : [];

        // Path 1: Rapid session invalidation burst.
        if ($eventType === 'session.invalidated') {
            if ($sessionKey !== null) {
                $this->removeSessionState($appId . '|' . $sessionKey);
            }
            $match = $this->evaluateThresholdRule($rule, $event, $nowTs);
            if ($match !== null) {
                $match['trigger_mode'] = 'rapid_invalidation';
                $match['reason'] = sprintf(
                    'Rule %s (v%s) matched: rapid session invalidation burst (%d events for %s within %ds, threshold: %d).',
                    $ruleId,
                    (string) $rule['version'],
                    (int) $match['count'],
                    (string) $match['correlation_key_type'],
                    $windowSeconds,
                    $threshold
                );
            }
            return $match;
        }

        // Path 2: Session lifecycle tracking for missing rotation after authentication.
        if ($sessionKey === null) {
            return null;
        }

        $stateKey = $appId . '|' . $sessionKey;
        $this->pruneExpiredSessions($nowTs, $windowSeconds);
        $state = $this->sessions[$stateKey] ?? null;

        if ($eventType === 'session.created') {
            $this->touchSessionState($stateKey, [
                'created_at' => $nowTs,
                'created_event_id' => $eventId,
                'auth_at' => null,
                'auth_event_id' => null,
                'rotated_after_auth' => false,
                'awaiting_rotation' => false,
                'last_seen_at' => $nowTs,
            ]);
            return null;
        }

        if ($eventType === 'session.rotated') {
            $updated = $state ?? [
                'created_at' => $nowTs,
                'created_event_id' => null,
                'auth_at' => null,
                'auth_event_id' => null,
            ];
            $updated['rotated_after_auth'] = true;
            $updated['awaiting_rotation'] = false;
            $updated['last_seen_at'] = $nowTs;
            $this->touchSessionState($stateKey, $updated);
            return null;
        }

        if ($eventType === 'auth.login_success' || $eventType === 'admin.auth_success') {
            $explicitlyRotated = $features['session_rotated'] ?? null;
            $wasPreCreated = $state !== null && $state['created_at'] !== null;

            $newState = [
                'created_at' => $state['created_at'] ?? $nowTs,
                'created_event_id' => $state['created_event_id'] ?? null,
                'auth_at' => $nowTs,
                'auth_event_id' => $eventId,
                'rotated_after_auth' => $explicitlyRotated === true,
                'awaiting_rotation' => $explicitlyRotated !== true && ($wasPreCreated || $explicitlyRotated === false),
                'last_seen_at' => $nowTs,
            ];
            $this->touchSessionState($stateKey, $newState);

            if ($explicitlyRotated === false) {
                $refs = [];
                if (is_string($newState['created_event_id'])) {
                    $refs[] = 'event:' . $newState['created_event_id'];
                }
                $refs[] = 'event:' . $eventId;
                return $this->buildSessionRotationMatch($rule, $sessionKey, array_values(array_unique($refs)), $windowSeconds);
            }

            return null;
        }

        if ($eventType === 'admin.action' && $state !== null && ($state['awaiting_rotation'] ?? false) === true && ($state['rotated_after_auth'] ?? false) === false) {
            $state['last_seen_at'] = $nowTs;
            $this->touchSessionState($stateKey, $state);

            $refs = [];
            if (is_string($state['created_event_id'] ?? null)) {
                $refs[] = 'event:' . $state['created_event_id'];
            }
            if (is_string($state['auth_event_id'] ?? null)) {
                $refs[] = 'event:' . $state['auth_event_id'];
            }
            $refs[] = 'event:' . $eventId;

            return $this->buildSessionRotationMatch($rule, $sessionKey, array_values(array_unique($refs)), $windowSeconds);
        }

        return null;
    }

    /**
     * @param array<string, mixed> $rule
     * @param list<string> $evidenceRefs
     * @return array<string, mixed>
     */
    private function buildSessionRotationMatch(array $rule, string $sessionKey, array $evidenceRefs, int $windowSeconds): array
    {
        $ruleId = (string) $rule['id'];
        $conditions = $rule['conditions'];

        return [
            'rule' => $rule,
            'rule_id' => $ruleId,
            'rule_version' => (string) $rule['version'],
            'classification' => (string) ($conditions['classification'] ?? $rule['category']),
            'correlation_key_type' => 'session_key',
            'correlation_key_value' => $sessionKey,
            'count' => count($evidenceRefs),
            'threshold' => 1,
            'window_seconds' => $windowSeconds,
            'evidence_refs' => $evidenceRefs,
            'trigger_mode' => 'missing_session_rotation',
            'reason' => sprintf(
                'Rule %s (v%s) matched: authenticated session_key used without observed session rotation within %ds window.',
                $ruleId,
                (string) $rule['version'],
                $windowSeconds
            ),
        ];
    }

    /**
     * Distinct target enumeration detection (e.g., KLY-RT-006 BOLA/IDOR):
     * triggers when >= threshold unique pseudonymized resource keys are accessed in window.
     *
     * @param array<string, mixed> $rule
     * @param array<string, mixed> $event
     * @return array<string, mixed>|null
     */
    private function evaluateDistinctTargetRule(array $rule, array $event, int $nowTs): ?array
    {
        $conditions = $rule['conditions'];
        if (!$this->matchesEventFilters($conditions, $event)) {
            return null;
        }
        $distinctFeature = (string) ($conditions['distinct_feature'] ?? '');
        $features = is_array($event['features'] ?? null) ? $event['features'] : [];
        $targetValue = $features[$distinctFeature] ?? null;
        if (!is_string($targetValue) || $targetValue === '') {
            return null;
        }

        $ruleId = (string) $rule['id'];
        $threshold = (int) $conditions['threshold'];
        $windowSeconds = (int) $conditions['window_seconds'];
        $correlationKeys = $conditions['correlation_keys'];
        $appId = (string) $event['application_id'];
        $eventId = (string) $event['event_id'];

        $bestMatch = null;
        foreach ($correlationKeys as $keyType) {
            $keyValue = $event[$keyType] ?? null;
            if (!is_string($keyValue) || $keyValue === '') {
                continue;
            }

            $bucketKey = $appId . '|' . $keyType . ':' . $keyValue;
            $entries = $this->recordInBucket($ruleId, $bucketKey, $nowTs, $eventId, $windowSeconds, $targetValue);

            $uniqueTargets = [];
            foreach ($entries as $entry) {
                if (isset($entry['target']) && is_string($entry['target']) && $entry['target'] !== '') {
                    $uniqueTargets[$entry['target']] = true;
                }
            }
            $distinctCount = count($uniqueTargets);

            if ($distinctCount >= $threshold) {
                if ($bestMatch === null || $distinctCount > $bestMatch['count']) {
                    $evidenceRefs = $this->entriesToEvidenceRefs($entries);
                    $bestMatch = [
                        'rule' => $rule,
                        'rule_id' => $ruleId,
                        'rule_version' => (string) $rule['version'],
                        'classification' => (string) ($conditions['classification'] ?? $rule['category']),
                        'correlation_key_type' => $keyType,
                        'correlation_key_value' => $keyValue,
                        'count' => $distinctCount,
                        'threshold' => $threshold,
                        'window_seconds' => $windowSeconds,
                        'evidence_refs' => $evidenceRefs,
                        'trigger_mode' => 'distinct_target_threshold',
                        'reason' => sprintf(
                            'Rule %s (v%s) matched: %d distinct targets accessed for %s within %ds window (threshold: %d).',
                            $ruleId,
                            (string) $rule['version'],
                            $distinctCount,
                            $keyType,
                            $windowSeconds,
                            $threshold
                        ),
                    ];
                }
            }
        }

        return $bestMatch;
    }

    /**
     * Record an event in a bounded sliding-window bucket with strict LRU key eviction.
     *
     * @return list<array{ts: int, event_id: string, target?: string}>
     */
    private function recordInBucket(
        string $ruleId,
        string $bucketKey,
        int $nowTs,
        string $eventId,
        int $windowSeconds,
        ?string $target = null
    ): array {
        if (!isset($this->buckets[$ruleId])) {
            $this->buckets[$ruleId] = [];
        }

        $cutoff = $nowTs - $windowSeconds;
        $existing = $this->buckets[$ruleId][$bucketKey] ?? [];

        // Prune expired events and deduplicate by event_id.
        $pruned = [];
        $seenEvent = false;
        foreach ($existing as $entry) {
            if ($entry['ts'] < $cutoff) {
                continue;
            }
            if ($entry['event_id'] === $eventId) {
                $seenEvent = true;
            }
            $pruned[] = $entry;
        }

        if (!$seenEvent) {
            $newEntry = ['ts' => $nowTs, 'event_id' => $eventId];
            if ($target !== null) {
                $newEntry['target'] = $target;
            }
            $pruned[] = $newEntry;
        }

        // Enforce strict per-bucket event cap (keep most recent entries).
        if (count($pruned) > $this->maxEventsPerBucket) {
            $pruned = array_slice($pruned, -$this->maxEventsPerBucket);
        }

        // Touch LRU position by unsetting and reinserting at tail.
        unset($this->buckets[$ruleId][$bucketKey]);
        $this->buckets[$ruleId][$bucketKey] = $pruned;

        // Enforce strict per-rule key cap.
        if (count($this->buckets[$ruleId]) > $this->maxKeysPerRule) {
            // First drop fully expired buckets to prefer keeping active keys.
            foreach ($this->buckets[$ruleId] as $candidateKey => $candidateEntries) {
                if ($candidateKey === $bucketKey) {
                    continue;
                }
                $latest = $candidateEntries === [] ? -1 : $candidateEntries[count($candidateEntries) - 1]['ts'];
                if ($latest < $cutoff) {
                    unset($this->buckets[$ruleId][$candidateKey]);
                }
                if (count($this->buckets[$ruleId]) <= $this->maxKeysPerRule) {
                    break;
                }
            }

            // If still over capacity, evict oldest LRU keys from the head.
            while (count($this->buckets[$ruleId]) > $this->maxKeysPerRule) {
                $oldestKey = array_key_first($this->buckets[$ruleId]);
                if ($oldestKey === null || $oldestKey === $bucketKey) {
                    break;
                }
                unset($this->buckets[$ruleId][$oldestKey]);
            }
        }

        return $pruned;
    }

    /**
     * @param array<string, mixed> $state
     */
    private function touchSessionState(string $stateKey, array $state): void
    {
        unset($this->sessions[$stateKey]);
        $this->sessions[$stateKey] = $state;

        while (count($this->sessions) > $this->maxTrackedSessions) {
            $oldest = array_key_first($this->sessions);
            if ($oldest === null || $oldest === $stateKey) {
                break;
            }
            unset($this->sessions[$oldest]);
        }
    }

    private function removeSessionState(string $stateKey): void
    {
        unset($this->sessions[$stateKey]);
    }

    private function pruneExpiredSessions(int $nowTs, int $windowSeconds): void
    {
        $cutoff = $nowTs - max($windowSeconds, 300);
        foreach ($this->sessions as $key => $state) {
            if (($state['last_seen_at'] ?? 0) < $cutoff) {
                unset($this->sessions[$key]);
            }
        }
    }

    /**
     * @param list<array{ts: int, event_id: string}> $entries
     * @return list<string>
     */
    private function entriesToEvidenceRefs(array $entries): array
    {
        $refs = [];
        foreach ($entries as $entry) {
            $ref = 'event:' . $entry['event_id'];
            $refs[$ref] = true;
        }
        return array_keys($refs);
    }
}
