<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield;

/**
 * Extracts deterministic, privacy-safe scalar features from normalized runtime events.
 */
final class FeatureExtractor
{
    /**
     * Enrich sanitized event features with deterministic scalar signals.
     * Ensures the returned array is always a non-empty associative map so
     * json_encode() always emits a JSON object conforming to event.schema.json.
     *
     * @param array<string, mixed> $event
     * @param array<string, string|int|float|bool|null> $sanitizedFeatures
     * @return array<string, string|int|float|bool|null>
     */
    public function extract(array $event, array $sanitizedFeatures, int $strippedCount = 0): array
    {
        $eventType = (string) ($event['event_type'] ?? 'request.observed');
        $parts = explode('.', $eventType, 2);
        $family = $parts[0] !== '' ? $parts[0] : 'unknown';

        $derived = [
            'event_family' => $family,
            'has_source_key' => isset($event['source_key']) && $event['source_key'] !== null,
            'has_account_key' => isset($event['account_key']) && $event['account_key'] !== null,
            'has_session_key' => isset($event['session_key']) && $event['session_key'] !== null,
            'credential_material_present' => false,
        ];

        if ($strippedCount > 0) {
            $derived['redacted_fields_count'] = $strippedCount;
        }

        $route = $event['route'] ?? null;
        if (is_string($route) && $route !== '') {
            $segments = array_values(array_filter(explode('/', trim($route, '/')), static fn (string $s): bool => $s !== ''));
            $derived['route_depth'] = count($segments);
        }

        // Caller-supplied sanitized scalar features override defaults only where safe;
        // credential_material_present remains boolean if provided.
        foreach ($sanitizedFeatures as $key => $value) {
            if ($key === 'credential_material_present' && !is_bool($value)) {
                continue;
            }
            $derived[$key] = $value;
        }

        return $derived;
    }
}
