<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield;

use Klyvex\Shield\Exception\ShieldException;
use Klyvex\Shield\Storage\InMemoryStorageAdapter;
use Klyvex\Shield\Storage\StorageAdapterInterface;

/**
 * Primary PHP Shield Runtime facade implementing Klyvex Shield's local-first
 * event instrumentation, redaction, deterministic correlation, risk scoring,
 * incident management, and local persistence pipeline.
 */
final class ShieldRuntime
{
    private string $applicationId;
    private PrivacyRedactor $redactor;
    private EventNormalizer $normalizer;
    private CorrelationEngine $correlationEngine;
    private RiskScorer $riskScorer;
    private IncidentManager $incidentManager;
    private StorageAdapterInterface $storage;

    /** @var list<array<string, mixed>> */
    private array $rules;

    /**
     * @param array<string, mixed> $config
     *   - application_id (string): Application identifier (default: 'klyvex_php_app')
     *   - hmac_key (string): >= 16-byte secret for HMAC-SHA256 pseudonymization (default: ephemeral 32-byte key)
     *   - rules_path (string): Path to JSON rule file (default: runtime/php/rules/default_rules.json)
     *   - rules (array): Explicit list of rule definitions (validated fail-closed; overrides rules_path)
     *   - rule_tuning (array): Per-rule bounded overrides (threshold, window_seconds, enabled_by_default, risk_contribution)
     *   - storage (StorageAdapterInterface): Storage adapter (default: InMemoryStorageAdapter)
     *   - max_keys_per_rule (int): Bounded correlation keys per rule (default: 1000)
     *   - max_events_per_bucket (int): Bounded events per correlation bucket (default: 100)
     *   - max_tracked_sessions (int): Bounded tracked session states (default: 1000)
     */
    public function __construct(array $config = [])
    {
        $appId = $config['application_id'] ?? 'klyvex_php_app';
        if (!is_string($appId) || trim($appId) === '') {
            throw new ShieldException('application_id must be a non-empty string.');
        }
        $this->applicationId = trim($appId);

        if (array_key_exists('hmac_key', $config)) {
            if (!is_string($config['hmac_key'])) {
                throw new ShieldException('hmac_key must be a string.');
            }
            $hmacKey = $config['hmac_key'];
        } else {
            $hmacKey = PrivacyRedactor::generateEphemeralKey();
        }
        $this->redactor = new PrivacyRedactor($hmacKey);
        $this->normalizer = new EventNormalizer($this->redactor, new FeatureExtractor());

        $ruleLoader = new RuleLoader();
        if (array_key_exists('rules', $config)) {
            if (!is_array($config['rules'])) {
                throw new ShieldException('rules configuration must be a list of rule arrays.');
            }
            $rules = $ruleLoader->loadFromArray($config['rules']);
        } else {
            $rulesPath = $config['rules_path'] ?? RuleLoader::defaultRulesPath();
            if (!is_string($rulesPath)) {
                throw new ShieldException('rules_path must be a string.');
            }
            $rules = $ruleLoader->loadFile($rulesPath);
        }

        if (isset($config['rule_tuning'])) {
            if (!is_array($config['rule_tuning'])) {
                throw new ShieldException('rule_tuning must be an associative array keyed by rule ID.');
            }
            $rules = $ruleLoader->applyTuning($rules, $config['rule_tuning']);
        }
        $this->rules = $rules;

        $storage = $config['storage'] ?? new InMemoryStorageAdapter();
        if (!$storage instanceof StorageAdapterInterface) {
            throw new ShieldException('storage must implement StorageAdapterInterface.');
        }
        $this->storage = $storage;

        $maxKeys = (int) ($config['max_keys_per_rule'] ?? 1000);
        $maxEventsPerBucket = (int) ($config['max_events_per_bucket'] ?? 100);
        $maxSessions = (int) ($config['max_tracked_sessions'] ?? 1000);

        $this->correlationEngine = new CorrelationEngine(
            $this->rules,
            $maxKeys,
            $maxEventsPerBucket,
            $maxSessions
        );
        $this->riskScorer = new RiskScorer();
        $this->incidentManager = new IncidentManager($this->storage, $this->riskScorer);
    }

    /**
     * Record any supported Klyvex runtime event through the full deterministic pipeline.
     *
     * @param array<string, mixed> $payload
     * @return array{
     *   event: array<string, mixed>,
     *   matches: list<array<string, mixed>>,
     *   risk: array<string, mixed>,
     *   incident: array<string, mixed>|null,
     *   incidents: list<array<string, mixed>>
     * }
     */
    public function record(string $eventType, array $payload = []): array
    {
        $event = $this->normalizer->normalize($eventType, $payload, $this->applicationId);
        $this->storage->saveEvent($event);

        $matches = $this->correlationEngine->evaluate($event);
        $risk = $this->riskScorer->calculate($matches, (string) $event['occurred_at']);
        $incidents = $this->incidentManager->processMatches($event, $matches);

        return [
            'event' => $event,
            'matches' => $matches,
            'risk' => $risk,
            'incident' => $incidents[0] ?? null,
            'incidents' => $incidents,
        ];
    }

    /** @param array<string, mixed> $payload */
    public function recordLoginSuccess(array $payload = []): array
    {
        return $this->record('auth.login_success', $payload);
    }

    /** @param array<string, mixed> $payload */
    public function recordLoginFailure(array $payload = []): array
    {
        return $this->record('auth.login_failure', $payload);
    }

    /** @param array<string, mixed> $payload */
    public function recordPasswordReset(array $payload = []): array
    {
        return $this->record('auth.password_reset', $payload);
    }

    /** @param array<string, mixed> $payload */
    public function recordAuthorizationDenied(array $payload = []): array
    {
        return $this->record('authorization.denied', $payload);
    }

    /** @param array<string, mixed> $payload */
    public function recordRequestObserved(array $payload = []): array
    {
        return $this->record('request.observed', $payload);
    }

    /**
     * Convenience wrapper for recording successful resource access (for KLY-RT-006 BOLA/IDOR detection).
     *
     * @param array<string, mixed> $payload
     */
    public function recordResourceAccess(array $payload = []): array
    {
        if (!isset($payload['status_code']) && !isset($payload['status_class'])) {
            $payload['status_code'] = 200;
        }
        return $this->record('request.observed', $payload);
    }

    /**
     * Convenience wrapper for recording financial/state mutations (for KLY-RT-007 idempotency/race detection).
     *
     * @param array<string, mixed> $payload
     */
    public function recordStateMutation(array $payload = []): array
    {
        if (!isset($payload['method'])) {
            $payload['method'] = 'POST';
        }
        if (!array_key_exists('idempotency_key_present', $payload) && !array_key_exists('idempotency_key', $payload)) {
            $payload['idempotency_key_present'] = false;
        }
        return $this->record('request.observed', $payload);
    }

    /** @param array<string, mixed> $payload */
    public function recordRequestMalformed(array $payload = []): array
    {
        return $this->record('request.malformed', $payload);
    }

    /** @param array<string, mixed> $payload */
    public function recordSessionCreated(array $payload = []): array
    {
        return $this->record('session.created', $payload);
    }

    /** @param array<string, mixed> $payload */
    public function recordSessionRotated(array $payload = []): array
    {
        return $this->record('session.rotated', $payload);
    }

    /** @param array<string, mixed> $payload */
    public function recordSessionInvalidated(array $payload = []): array
    {
        return $this->record('session.invalidated', $payload);
    }

    /** @param array<string, mixed> $payload */
    public function recordAdminAuthSuccess(array $payload = []): array
    {
        return $this->record('admin.auth_success', $payload);
    }

    /** @param array<string, mixed> $payload */
    public function recordAdminAuthFailure(array $payload = []): array
    {
        return $this->record('admin.auth_failure', $payload);
    }

    /** @param array<string, mixed> $payload */
    public function recordAdminAction(array $payload = []): array
    {
        return $this->record('admin.action', $payload);
    }

    /**
     * @param array<string, mixed> $filters
     * @return list<array<string, mixed>>
     */
    public function getEvents(array $filters = [], int $limit = 100): array
    {
        return $this->storage->getEvents($filters, $limit);
    }

    /**
     * @param array<string, mixed> $filters
     * @return list<array<string, mixed>>
     */
    public function getIncidents(array $filters = [], int $limit = 100): array
    {
        return $this->storage->getIncidents($filters, $limit);
    }

    /** @return array<string, mixed>|null */
    public function getIncident(string $incidentId): ?array
    {
        return $this->storage->getIncident($incidentId);
    }

    /** @return array<string, mixed> */
    public function updateIncidentStatus(
        string $incidentId,
        string $status,
        ?string $summary = null,
        ?string $occurredAt = null
    ): array {
        return $this->incidentManager->updateStatus($incidentId, $status, $summary, $occurredAt);
    }

    /** @return list<array<string, mixed>> */
    public function getRules(): array
    {
        return $this->rules;
    }

    /** @return array<string, mixed> */
    public function getCorrelationStats(): array
    {
        return $this->correlationEngine->getStats();
    }

    public function getStorage(): StorageAdapterInterface
    {
        return $this->storage;
    }
}
