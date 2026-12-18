<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield;

use Klyvex\Shield\Exception\InvalidEventException;

/**
 * Normalizes application-level signals into strict Klyvex Runtime Events
 * conforming to specification/event.schema.json.
 */
final class EventNormalizer
{
    public const SCHEMA_VERSION = '0.1.0';
    public const EVENT_VERSION = '1';

    /** @var list<string> */
    public const ALLOWED_EVENT_TYPES = [
        'auth.login_success',
        'auth.login_failure',
        'auth.password_reset',
        'authorization.denied',
        'request.observed',
        'request.malformed',
        'session.created',
        'session.rotated',
        'session.invalidated',
        'admin.auth_success',
        'admin.auth_failure',
        'admin.action',
    ];

    /** @var list<string> */
    public const ALLOWED_OUTCOMES = [
        'success',
        'failure',
        'denied',
        'unknown',
    ];

    /** @var array<string, string> */
    private const DEFAULT_OUTCOMES = [
        'auth.login_success' => 'success',
        'auth.login_failure' => 'failure',
        'auth.password_reset' => 'unknown',
        'authorization.denied' => 'denied',
        'request.observed' => 'unknown',
        'request.malformed' => 'failure',
        'session.created' => 'success',
        'session.rotated' => 'success',
        'session.invalidated' => 'success',
        'admin.auth_success' => 'success',
        'admin.auth_failure' => 'failure',
        'admin.action' => 'unknown',
    ];

    private PrivacyRedactor $redactor;
    private FeatureExtractor $featureExtractor;

    public function __construct(PrivacyRedactor $redactor, ?FeatureExtractor $featureExtractor = null)
    {
        $this->redactor = $redactor;
        $this->featureExtractor = $featureExtractor ?? new FeatureExtractor();
    }

    /**
     * Normalize and redact an application signal into a schema-compliant event array.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function normalize(string $eventType, array $payload, string $applicationId): array
    {
        if (!in_array($eventType, self::ALLOWED_EVENT_TYPES, true)) {
            throw new InvalidEventException(sprintf('Unsupported event_type "%s".', $eventType));
        }

        $appId = trim($applicationId);
        if ($appId === '') {
            throw new InvalidEventException('application_id must be a non-empty string.');
        }

        $eventId = $this->resolveEventId($payload['event_id'] ?? null);
        $occurredAt = $this->resolveTimestamp($payload['occurred_at'] ?? null);

        // Extract and pseudonymize identity/correlation keys; raw inputs are never retained.
        $rawSource = $this->extractOptionalString($payload, ['source_key', 'source', 'ip', 'client_ip']);
        $rawAccount = $this->extractOptionalString($payload, ['account_key', 'account', 'user_id', 'username', 'email']);
        $rawSession = $this->extractOptionalString($payload, ['session_key', 'session', 'session_id', 'session_token']);

        $sourceKey = $this->redactor->pseudonymizeSource($rawSource);
        $accountKey = $this->redactor->pseudonymizeAccount($rawAccount);
        $sessionKey = $this->redactor->pseudonymizeSession($rawSession);

        $rawRoute = isset($payload['route']) ? $this->requireOptionalString($payload['route'], 'route') : null;
        $route = $this->redactor->normalizeRoute($rawRoute);

        $method = $this->resolveMethod($payload['method'] ?? null);
        $statusClass = $this->resolveStatusClass($payload['status_class'] ?? null, $payload['status_code'] ?? null);
        $outcome = $this->resolveOutcome($payload['outcome'] ?? null, $eventType);

        $rawFeatures = $payload['features'] ?? [];
        if (!is_array($rawFeatures)) {
            throw new InvalidEventException('features must be an associative array.');
        }

        // Pseudonymize resource identifiers (for BOLA/IDOR correlation) and reduce
        // idempotency_key to a safe boolean presence flag before feature sanitization.
        $rawResource = $this->extractOptionalString($payload, ['resource_id', 'owner_id', 'target_id']);
        if ($rawResource === null) {
            $rawResource = $this->extractOptionalString($rawFeatures, ['resource_id', 'owner_id', 'target_id']);
        }
        $resourceKey = $this->redactor->pseudonymizeResource($rawResource);

        $idempotencyPresent = null;
        if (array_key_exists('idempotency_key_present', $payload) && is_bool($payload['idempotency_key_present'])) {
            $idempotencyPresent = $payload['idempotency_key_present'];
        } elseif (array_key_exists('idempotency_key', $payload) && is_string($payload['idempotency_key'])) {
            $idempotencyPresent = trim($payload['idempotency_key']) !== '';
        } elseif (array_key_exists('idempotency_key', $rawFeatures) && is_string($rawFeatures['idempotency_key'])) {
            $idempotencyPresent = trim($rawFeatures['idempotency_key']) !== '';
        }

        unset(
            $rawFeatures['resource_id'],
            $rawFeatures['owner_id'],
            $rawFeatures['target_id'],
            $rawFeatures['idempotency_key']
        );

        $sanitizedFeaturesResult = $this->redactor->sanitizeFeatures($rawFeatures);
        if ($resourceKey !== null && !isset($sanitizedFeaturesResult['features']['resource_key'])) {
            $sanitizedFeaturesResult['features']['resource_key'] = $resourceKey;
        }
        if ($idempotencyPresent !== null && !array_key_exists('idempotency_key_present', $sanitizedFeaturesResult['features'])) {
            $sanitizedFeaturesResult['features']['idempotency_key_present'] = $idempotencyPresent;
        }

        $rawMetadata = $payload['metadata'] ?? [];
        if (!is_array($rawMetadata)) {
            throw new InvalidEventException('metadata must be an associative array.');
        }
        $sanitizedMetadataResult = $this->redactor->sanitizeMetadata($rawMetadata);

        $totalStripped = $sanitizedFeaturesResult['stripped_count'] + $sanitizedMetadataResult['stripped_count'];

        // Count any explicitly prohibited top-level keys passed into payload (never stored).
        foreach (array_keys($payload) as $topKey) {
            if (!is_string($topKey)) {
                continue;
            }
            if (in_array($topKey, [
                'event_id', 'occurred_at', 'source_key', 'source', 'ip', 'client_ip',
                'account_key', 'account', 'user_id', 'username', 'email',
                'session_key', 'session', 'session_id', 'session_token',
                'route', 'method', 'status_class', 'status_code', 'outcome',
                'resource_id', 'owner_id', 'target_id',
                'idempotency_key', 'idempotency_key_present',
                'features', 'metadata',
            ], true)) {
                continue;
            }
            if ($this->redactor->isProhibitedKey($topKey)) {
                $totalStripped++;
            }
        }

        $event = [
            'schema_version' => self::SCHEMA_VERSION,
            'event_id' => $eventId,
            'event_version' => self::EVENT_VERSION,
            'event_type' => $eventType,
            'occurred_at' => $occurredAt,
            'application_id' => $appId,
            'source_key' => $sourceKey,
            'account_key' => $accountKey,
            'session_key' => $sessionKey,
            'route' => $route,
            'method' => $method,
            'status_class' => $statusClass,
            'outcome' => $outcome,
            'features' => [],
        ];

        $event['features'] = $this->featureExtractor->extract(
            $event,
            $sanitizedFeaturesResult['features'],
            $totalStripped
        );

        if ($sanitizedMetadataResult['metadata'] !== []) {
            $event['metadata'] = $sanitizedMetadataResult['metadata'];
        }

        return $event;
    }

    public static function formatUtcTimestamp(\DateTimeInterface $dt): string
    {
        return \DateTimeImmutable::createFromInterface($dt)
            ->setTimezone(new \DateTimeZone('UTC'))
            ->format('Y-m-d\TH:i:s\Z');
    }

    public static function parseTimestampToUnix(string $rfc3339): int
    {
        try {
            $dt = new \DateTimeImmutable($rfc3339);
        } catch (\Throwable $e) {
            throw new InvalidEventException('Invalid RFC3339 timestamp.', 0, $e);
        }
        return $dt->getTimestamp();
    }

    private function resolveEventId(mixed $raw): string
    {
        if ($raw === null) {
            return 'evt_' . bin2hex(random_bytes(12));
        }
        if (!is_string($raw)) {
            throw new InvalidEventException('event_id must be a non-empty string.');
        }
        $clean = trim($raw);
        if ($clean === '' || strlen($clean) > 128 || preg_match('/^[A-Za-z0-9._:-]+$/', $clean) !== 1) {
            throw new InvalidEventException('event_id contains invalid characters or length.');
        }
        return $clean;
    }

    private function resolveTimestamp(mixed $raw): string
    {
        if ($raw === null) {
            return self::formatUtcTimestamp(new \DateTimeImmutable('now', new \DateTimeZone('UTC')));
        }
        if ($raw instanceof \DateTimeInterface) {
            return self::formatUtcTimestamp($raw);
        }
        if (is_int($raw)) {
            if ($raw < 0) {
                throw new InvalidEventException('occurred_at Unix timestamp must be non-negative.');
            }
            return self::formatUtcTimestamp((new \DateTimeImmutable('@' . $raw))->setTimezone(new \DateTimeZone('UTC')));
        }
        if (is_string($raw)) {
            $trimmed = trim($raw);
            if ($trimmed === '') {
                throw new InvalidEventException('occurred_at must not be an empty string.');
            }
            // Enforce strict ISO-8601 / RFC3339 date-time format with timezone designator.
            if (preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/', $trimmed) !== 1) {
                throw new InvalidEventException('occurred_at must be a valid RFC3339 date-time string.');
            }
            try {
                $dt = new \DateTimeImmutable($trimmed);
            } catch (\Throwable $e) {
                throw new InvalidEventException('Unable to parse occurred_at timestamp.', 0, $e);
            }
            return self::formatUtcTimestamp($dt);
        }
        throw new InvalidEventException('occurred_at must be an RFC3339 string, DateTimeInterface, integer timestamp, or null.');
    }

    /**
     * @param array<string, mixed> $payload
     * @param list<string> $keys
     */
    private function extractOptionalString(array $payload, array $keys): ?string
    {
        foreach ($keys as $key) {
            if (array_key_exists($key, $payload) && $payload[$key] !== null) {
                if (!is_string($payload[$key]) && !is_int($payload[$key])) {
                    throw new InvalidEventException(sprintf('Field "%s" must be a string or null.', $key));
                }
                return (string) $payload[$key];
            }
        }
        return null;
    }

    private function requireOptionalString(mixed $value, string $field): ?string
    {
        if ($value === null) {
            return null;
        }
        if (!is_string($value)) {
            throw new InvalidEventException(sprintf('Field "%s" must be a string or null.', $field));
        }
        return $value;
    }

    private function resolveMethod(mixed $raw): ?string
    {
        if ($raw === null) {
            return null;
        }
        if (!is_string($raw)) {
            throw new InvalidEventException('method must be a string or null.');
        }
        $clean = strtoupper(trim($raw));
        if ($clean === '') {
            return null;
        }
        if (preg_match('/^[A-Z]{2,16}$/', $clean) !== 1) {
            throw new InvalidEventException('method must be a valid HTTP verb.');
        }
        return $clean;
    }

    private function resolveStatusClass(mixed $rawStatusClass, mixed $rawStatusCode): ?string
    {
        if ($rawStatusClass !== null) {
            if (is_int($rawStatusClass)) {
                return $this->statusCodeToClass($rawStatusClass);
            }
            if (!is_string($rawStatusClass)) {
                throw new InvalidEventException('status_class must match ^[1-5]xx$ or be null.');
            }
            $clean = strtolower(trim($rawStatusClass));
            if ($clean === '') {
                return null;
            }
            if (preg_match('/^[1-5]xx$/', $clean) !== 1) {
                throw new InvalidEventException(sprintf('Invalid status_class "%s"; expected ^[1-5]xx$.', $rawStatusClass));
            }
            return $clean;
        }

        if ($rawStatusCode !== null) {
            if (!is_int($rawStatusCode)) {
                throw new InvalidEventException('status_code must be an integer between 100 and 599.');
            }
            return $this->statusCodeToClass($rawStatusCode);
        }

        return null;
    }

    private function statusCodeToClass(int $code): string
    {
        if ($code < 100 || $code > 599) {
            throw new InvalidEventException(sprintf('HTTP status_code %d is out of valid range 100..599.', $code));
        }
        return intdiv($code, 100) . 'xx';
    }

    private function resolveOutcome(mixed $rawOutcome, string $eventType): ?string
    {
        if ($rawOutcome === null) {
            return self::DEFAULT_OUTCOMES[$eventType] ?? 'unknown';
        }
        if (!is_string($rawOutcome)) {
            throw new InvalidEventException('outcome must be a valid outcome enum string or null.');
        }
        $clean = strtolower(trim($rawOutcome));
        if (!in_array($clean, self::ALLOWED_OUTCOMES, true)) {
            throw new InvalidEventException(sprintf('Invalid outcome "%s".', $rawOutcome));
        }
        return $clean;
    }
}
