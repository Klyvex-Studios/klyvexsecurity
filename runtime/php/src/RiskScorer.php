<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield;

/**
 * Deterministic risk calculator producing risk summaries strictly conforming
 * to specification/risk.schema.json without double-counting duplicate rules or evidence.
 */
final class RiskScorer
{
    public const SCHEMA_VERSION = '0.1.0';
    public const MODEL_VERSION = '0.1.0';
    public const MAX_EVIDENCE_REFS_PER_CONTRIBUTION = 100;

    /** @var array<string, float> */
    private const SEVERITY_DEFAULT_WEIGHTS = [
        'informational' => 0.0,
        'low' => 10.0,
        'medium' => 20.0,
        'high' => 35.0,
        'critical' => 60.0,
    ];

    /**
     * Compute a deterministic risk summary from rule matches and optional prior risk state.
     *
     * @param list<array<string, mixed>> $matches
     * @param array<string, mixed>|null $existingRisk
     * @return array<string, mixed>
     */
    public function calculate(array $matches, ?string $calculatedAt = null, ?array $existingRisk = null): array
    {
        $timestamp = $calculatedAt ?? EventNormalizer::formatUtcTimestamp(
            new \DateTimeImmutable('now', new \DateTimeZone('UTC'))
        );

        /** @var array<string, array<string, mixed>> $byRule */
        $byRule = [];

        if ($existingRisk !== null && isset($existingRisk['contributions']) && is_array($existingRisk['contributions'])) {
            foreach ($existingRisk['contributions'] as $contrib) {
                if (!is_array($contrib) || !isset($contrib['rule_id'])) {
                    continue;
                }
                $ruleId = (string) $contrib['rule_id'];
                $byRule[$ruleId] = [
                    'rule_id' => $ruleId,
                    'rule_version' => (string) ($contrib['rule_version'] ?? '0.1.0'),
                    'value' => $this->normalizeValue($contrib['value'] ?? 0),
                    'reason' => (string) ($contrib['reason'] ?? 'Matched deterministic runtime rule.'),
                    'evidence_refs' => $this->uniqueBoundedRefs($contrib['evidence_refs'] ?? []),
                ];
            }
        }

        foreach ($matches as $match) {
            $rule = $match['rule'] ?? [];
            $ruleId = (string) ($match['rule_id'] ?? $rule['id'] ?? '');
            if ($ruleId === '') {
                continue;
            }
            $ruleVersion = (string) ($match['rule_version'] ?? $rule['version'] ?? '0.1.0');
            $weight = $this->resolveRuleWeight($rule);
            $reason = trim((string) ($match['reason'] ?? 'Deterministic runtime rule threshold reached.'));
            if ($reason === '') {
                $reason = sprintf('Deterministic runtime rule %s matched.', $ruleId);
            }
            $newRefs = is_array($match['evidence_refs'] ?? null) ? $match['evidence_refs'] : [];

            if (isset($byRule[$ruleId])) {
                $mergedRefs = $this->uniqueBoundedRefs(array_merge($byRule[$ruleId]['evidence_refs'], $newRefs));
                $byRule[$ruleId]['rule_version'] = $ruleVersion;
                $byRule[$ruleId]['value'] = max($byRule[$ruleId]['value'], $weight);
                $byRule[$ruleId]['reason'] = $reason;
                $byRule[$ruleId]['evidence_refs'] = $mergedRefs;
            } else {
                $byRule[$ruleId] = [
                    'rule_id' => $ruleId,
                    'rule_version' => $ruleVersion,
                    'value' => $weight,
                    'reason' => $reason,
                    'evidence_refs' => $this->uniqueBoundedRefs($newRefs),
                ];
            }
        }

        ksort($byRule);
        $contributions = array_values($byRule);

        $score = 0.0;
        foreach ($contributions as $contrib) {
            $score += (float) $contrib['value'];
        }
        $score = $this->normalizeValue($score);

        return [
            'schema_version' => self::SCHEMA_VERSION,
            'score' => $score,
            'band' => self::scoreToBand($score),
            'contributions' => $contributions,
            'calculated_at' => $timestamp,
            'model_version' => self::MODEL_VERSION,
        ];
    }

    public static function scoreToBand(int|float $score): string
    {
        if ($score <= 0) {
            return 'informational';
        }
        if ($score < 15) {
            return 'low';
        }
        if ($score < 35) {
            return 'medium';
        }
        if ($score < 60) {
            return 'high';
        }
        return 'critical';
    }

    /**
     * @param array<string, mixed> $rule
     */
    private function resolveRuleWeight(array $rule): int|float
    {
        if (array_key_exists('risk_contribution', $rule) && $rule['risk_contribution'] !== null) {
            return $this->normalizeValue($rule['risk_contribution']);
        }
        $severity = (string) ($rule['severity'] ?? 'medium');
        return $this->normalizeValue(self::SEVERITY_DEFAULT_WEIGHTS[$severity] ?? 20.0);
    }

    private function normalizeValue(mixed $val): int|float
    {
        $num = max(0.0, round((float) $val, 2));
        if (floor($num) === $num) {
            return (int) $num;
        }
        return $num;
    }

    /**
     * @param array<mixed> $refs
     * @return list<string>
     */
    private function uniqueBoundedRefs(array $refs): array
    {
        $seen = [];
        foreach ($refs as $ref) {
            if (!is_string($ref) || $ref === '') {
                continue;
            }
            $seen[$ref] = true;
        }
        $unique = array_keys($seen);
        if (count($unique) > self::MAX_EVIDENCE_REFS_PER_CONTRIBUTION) {
            $unique = array_slice($unique, -self::MAX_EVIDENCE_REFS_PER_CONTRIBUTION);
        }
        return $unique;
    }
}
