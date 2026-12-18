<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield;

use Klyvex\Shield\Exception\ShieldException;

/**
 * Privacy minimization, redaction, and keyed HMAC-SHA256 pseudonymization
 * aligned with docs/TELEMETRY_SPEC.md and docs/PRIVACY_MODEL.md.
 */
final class PrivacyRedactor
{
    public const MIN_HMAC_KEY_BYTES = 16;
    public const MAX_STRING_LENGTH = 256;
    public const MAX_FEATURES_COUNT = 64;
    public const MAX_METADATA_KEYS = 64;
    public const MAX_METADATA_DEPTH = 3;

    /**
     * Explicit safe boolean/summary indicator keys that mention security concepts
     * without carrying credential material.
     *
     * @var array<string, true>
     */
    private const SAFE_INDICATOR_KEYS = [
        'credential_material_present' => true,
        'session_rotated' => true,
        'mfa_verified' => true,
        'token_expired' => true,
        'password_reset_requested' => true,
        'has_source_key' => true,
        'has_account_key' => true,
        'has_session_key' => true,
        'correlation_key_type' => true,
        'correlation_key_value' => true,
        'resource_key' => true,
        'idempotency_key_present' => true,
    ];

    /**
     * Exact normalized key names that must never be persisted.
     *
     * @var array<string, true>
     */
    private const PROHIBITED_EXACT_KEYS = [
        'pwd' => true,
        'token' => true,
        'credential' => true,
        'credentials' => true,
        'body' => true,
        'payload' => true,
        'headers' => true,
        'header' => true,
        'email' => true,
        'username' => true,
        'user' => true,
        'ip' => true,
        'pem' => true,
        'key' => true,
        'auth' => true,
    ];

    /**
     * Substrings indicating prohibited raw secret/PII/body fields.
     *
     * @var list<string>
     */
    private const PROHIBITED_KEY_SUBSTRINGS = [
        'password',
        'passwd',
        'passphrase',
        'secret',
        'api_key',
        'apikey',
        'access_key',
        'private_key',
        'privkey',
        'authorization',
        'auth_header',
        'bearer',
        'cookie',
        'phpsessid',
        'session_id',
        'sessionid',
        'session_token',
        'raw_session',
        'access_token',
        'refresh_token',
        'id_token',
        'csrf_token',
        'jwt',
        'request_body',
        'raw_body',
        'payload_body',
        'raw_headers',
        'raw_ip',
        'client_ip',
        'ip_address',
        'user_email',
        'credit_card',
        'card_number',
        'cvv',
        'ssn',
    ];

    private string $hmacKey;

    public function __construct(string $hmacKey)
    {
        if (strlen($hmacKey) < self::MIN_HMAC_KEY_BYTES) {
            throw new ShieldException(
                sprintf('HMAC pseudonymization key must be at least %d bytes.', self::MIN_HMAC_KEY_BYTES)
            );
        }
        $this->hmacKey = $hmacKey;
    }

    public static function generateEphemeralKey(): string
    {
        return random_bytes(32);
    }

    public function pseudonymizeSource(?string $rawSource): ?string
    {
        return $this->pseudonymize('source', 'src_', $rawSource);
    }

    public function pseudonymizeAccount(?string $rawAccount): ?string
    {
        return $this->pseudonymize('account', 'acct_', $rawAccount);
    }

    public function pseudonymizeSession(?string $rawSession): ?string
    {
        return $this->pseudonymize('session', 'sess_', $rawSession);
    }

    public function pseudonymizeResource(?string $rawResource): ?string
    {
        return $this->pseudonymize('resource', 'res_', $rawResource);
    }

    private function pseudonymize(string $domain, string $prefix, ?string $raw): ?string
    {
        if ($raw === null) {
            return null;
        }
        $normalized = trim($raw);
        if ($normalized === '') {
            return null;
        }
        $digest = hash_hmac('sha256', $domain . ':' . $normalized, $this->hmacKey);
        return $prefix . substr($digest, 0, 24);
    }

    public function isProhibitedKey(string $key): bool
    {
        $normalized = strtolower(trim($key));
        $normalized = (string) preg_replace('/[\-\.\s]+/', '_', $normalized);
        if ($normalized === '') {
            return true;
        }
        if (isset(self::SAFE_INDICATOR_KEYS[$normalized])) {
            return false;
        }
        if (isset(self::PROHIBITED_EXACT_KEYS[$normalized])) {
            return true;
        }
        foreach (self::PROHIBITED_KEY_SUBSTRINGS as $needle) {
            if (str_contains($normalized, $needle)) {
                return true;
            }
        }
        return false;
    }

    public function looksLikeSecretValue(string $value): bool
    {
        $trimmed = trim($value);
        if ($trimmed === '') {
            return false;
        }

        if (preg_match('/-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----/i', $trimmed) === 1) {
            return true;
        }
        if (preg_match('/^(?:Bearer|Basic|Digest)\s+\S+/i', $trimmed) === 1) {
            return true;
        }
        if (preg_match('/\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk_(?:live|test)_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/', $trimmed) === 1) {
            return true;
        }
        if (preg_match('/^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/', $trimmed) === 1) {
            return true;
        }
        if (preg_match('/(?:^|[\s;&])(?:password|passwd|secret|api_key|token|phpsessid|authorization|cookie)\s*[:=]\s*\S+/i', $trimmed) === 1) {
            return true;
        }

        return false;
    }

    /**
     * Normalize an HTTP route by stripping query parameters, fragments, and control chars.
     */
    public function normalizeRoute(?string $route): ?string
    {
        if ($route === null) {
            return null;
        }
        $clean = trim($route);
        if ($clean === '') {
            return null;
        }
        // Strip query strings and URL fragments to prevent token/credential leakage.
        $clean = (string) preg_replace('/[?#].*$/', '', $clean);
        // Strip ASCII control characters.
        $clean = (string) preg_replace('/[\x00-\x1F\x7F]+/', '', $clean);
        // Collapse repeated slashes.
        $clean = (string) preg_replace('#/+#', '/', $clean);
        $clean = trim($clean);
        if ($clean === '') {
            return null;
        }
        if (strlen($clean) > self::MAX_STRING_LENGTH) {
            $clean = substr($clean, 0, self::MAX_STRING_LENGTH);
        }
        return $clean;
    }

    /**
     * Sanitize event features to scalar-only values (event.schema.json) while stripping
     * prohibited keys and secret-like string values.
     *
     * @param array<mixed> $rawFeatures
     * @return array{features: array<string, string|int|float|bool|null>, stripped_count: int}
     */
    public function sanitizeFeatures(array $rawFeatures): array
    {
        $sanitized = [];
        $stripped = 0;

        foreach ($rawFeatures as $key => $value) {
            if (!is_string($key)) {
                $stripped++;
                continue;
            }
            $cleanKey = trim($key);
            if ($cleanKey === '' || $this->isProhibitedKey($cleanKey)) {
                $stripped++;
                continue;
            }
            if (count($sanitized) >= self::MAX_FEATURES_COUNT) {
                $stripped++;
                continue;
            }

            if ($value === null || is_bool($value) || is_int($value)) {
                $sanitized[$cleanKey] = $value;
                continue;
            }
            if (is_float($value)) {
                if (!is_finite($value)) {
                    $stripped++;
                    continue;
                }
                $sanitized[$cleanKey] = $value;
                continue;
            }
            if (is_string($value)) {
                if (strlen($value) > self::MAX_STRING_LENGTH || $this->looksLikeSecretValue($value)) {
                    $stripped++;
                    continue;
                }
                $cleanVal = (string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value);
                $sanitized[$cleanKey] = trim($cleanVal);
                continue;
            }

            // Nested arrays, objects, or resources are not permitted in schema features.
            $stripped++;
        }

        return [
            'features' => $sanitized,
            'stripped_count' => $stripped,
        ];
    }

    /**
     * Sanitize event or incident metadata recursively with bounded depth and strict redaction.
     *
     * @param array<mixed> $rawMetadata
     * @return array{metadata: array<string, mixed>, stripped_count: int}
     */
    public function sanitizeMetadata(array $rawMetadata, int $depth = 0): array
    {
        if ($depth >= self::MAX_METADATA_DEPTH) {
            return ['metadata' => [], 'stripped_count' => count($rawMetadata)];
        }

        $sanitized = [];
        $stripped = 0;

        foreach ($rawMetadata as $key => $value) {
            if (!is_string($key)) {
                $stripped++;
                continue;
            }
            $cleanKey = trim($key);
            if ($cleanKey === '' || $this->isProhibitedKey($cleanKey)) {
                $stripped++;
                continue;
            }
            if (count($sanitized) >= self::MAX_METADATA_KEYS) {
                $stripped++;
                continue;
            }

            if ($value === null || is_bool($value) || is_int($value)) {
                $sanitized[$cleanKey] = $value;
                continue;
            }
            if (is_float($value)) {
                if (!is_finite($value)) {
                    $stripped++;
                    continue;
                }
                $sanitized[$cleanKey] = $value;
                continue;
            }
            if (is_string($value)) {
                if (strlen($value) > self::MAX_STRING_LENGTH || $this->looksLikeSecretValue($value)) {
                    $stripped++;
                    continue;
                }
                $cleanVal = (string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value);
                $sanitized[$cleanKey] = trim($cleanVal);
                continue;
            }
            if (is_array($value)) {
                if (array_is_list($value)) {
                    $cleanList = [];
                    foreach ($value as $item) {
                        if (count($cleanList) >= self::MAX_METADATA_KEYS) {
                            $stripped++;
                            break;
                        }
                        if ($item === null || is_bool($item) || is_int($item)) {
                            $cleanList[] = $item;
                        } elseif (is_float($item) && is_finite($item)) {
                            $cleanList[] = $item;
                        } elseif (is_string($item) && strlen($item) <= self::MAX_STRING_LENGTH && !$this->looksLikeSecretValue($item)) {
                            $cleanList[] = trim((string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', $item));
                        } else {
                            $stripped++;
                        }
                    }
                    $sanitized[$cleanKey] = $cleanList;
                } else {
                    $nested = $this->sanitizeMetadata($value, $depth + 1);
                    $stripped += $nested['stripped_count'];
                    if ($nested['metadata'] !== []) {
                        $sanitized[$cleanKey] = $nested['metadata'];
                    }
                }
                continue;
            }

            $stripped++;
        }

        return [
            'metadata' => $sanitized,
            'stripped_count' => $stripped,
        ];
    }
}
