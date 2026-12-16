<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield;

use Klyvex\Shield\Exception\ShieldException;
use Klyvex\Shield\Storage\StorageAdapterInterface;

/**
 * Deterministic incident lifecycle manager producing incidents strictly conforming
 * to specification/incident.schema.json.
 */
final class IncidentManager
{
    public const SCHEMA_VERSION = '0.1.0';
    public const MAX_EVIDENCE_REFS = 100;
    public const MAX_TIMELINE_ENTRIES = 50;

    /** @var list<string> */
    public const ALLOWED_STATUSES = ['open', 'investigating', 'resolved', 'closed'];

    /** @var array<string, int> */
    private const CONFIDENCE_RANK = [
        'requires_review' => 0,
        'possible' => 1,
        'likely' => 2,
        'confirmed' => 3,
    ];

    private StorageAdapterInterface $storage;
    private RiskScorer $riskScorer;

    public function __construct(StorageAdapterInterface $storage, RiskScorer $riskScorer)
    {
        $this->storage = $storage;
        $this->riskScorer = $riskScorer;
    }

    /**
     * Create or deterministically update open incident(s) for matched rules on an event.
     *
     * @param array<string, mixed> $event
     * @param list<array<string, mixed>> $matches
     * @return list<array<string, mixed>>
     */
    public function processMatches(array $event, array $matches): array
    {
        if ($matches === []) {
            return [];
        }

        // Group matches by (classification, correlation_key_type, correlation_key_value)
        // so related rule triggers coalesce into one explainable incident.
        /** @var array<string, list<array<string, mixed>>> $groups */
        $groups = [];
        foreach ($matches as $match) {
            $groupKey = $match['classification'] . '|' . $match['correlation_key_type'] . '|' . $match['correlation_key_value'];
            $groups[$groupKey][] = $match;
        }

        $incidents = [];
        foreach ($groups as $groupMatches) {
            $incidents[] = $this->upsertIncident($event, $groupMatches);
        }

        return $incidents;
    }

    /**
     * Transition an existing incident's status and append a timeline audit entry.
     *
     * @return array<string, mixed>
     */
    public function updateStatus(
        string $incidentId,
        string $newStatus,
        ?string $summary = null,
        ?string $occurredAt = null
    ): array {
        if (!in_array($newStatus, self::ALLOWED_STATUSES, true)) {
            throw new ShieldException(sprintf('Invalid incident status "%s".', $newStatus));
        }

        $incident = $this->storage->getIncident($incidentId);
        if ($incident === null) {
            throw new ShieldException(sprintf('Incident "%s" not found.', $incidentId));
        }

        $timestamp = $occurredAt ?? EventNormalizer::formatUtcTimestamp(
            new \DateTimeImmutable('now', new \DateTimeZone('UTC'))
        );
        $oldStatus = (string) $incident['status'];
        $incident['status'] = $newStatus;
        $incident['updated_at'] = $timestamp;

        $entrySummary = ($summary !== null && trim($summary) !== '')
            ? trim($summary)
            : sprintf('Incident status changed from %s to %s.', $oldStatus, $newStatus);

        $incident['timeline'][] = [
            'occurred_at' => $timestamp,
            'type' => 'incident.status_changed',
            'summary' => $entrySummary,
            'event_ref' => null,
        ];
        if (count($incident['timeline']) > self::MAX_TIMELINE_ENTRIES) {
            $incident['timeline'] = array_slice($incident['timeline'], -self::MAX_TIMELINE_ENTRIES);
        }

        $this->storage->saveIncident($incident);
        return $incident;
    }

    /**
     * @param array<string, mixed> $event
     * @param list<array<string, mixed>> $groupMatches
     * @return array<string, mixed>
     */
    private function upsertIncident(array $event, array $groupMatches): array
    {
        $primary = $groupMatches[0];
        $applicationId = (string) $event['application_id'];
        $classification = (string) $primary['classification'];
        $corrKeyType = (string) $primary['correlation_key_type'];
        $corrKeyValue = (string) $primary['correlation_key_value'];
        $occurredAt = (string) $event['occurred_at'];
        $eventId = (string) $event['event_id'];

        $existing = $this->storage->findOpenIncident(
            $applicationId,
            $classification,
            $corrKeyType,
            $corrKeyValue
        );

        $risk = $this->riskScorer->calculate(
            $groupMatches,
            $occurredAt,
            $existing['risk'] ?? null
        );

        $ruleIds = $existing['rule_ids'] ?? [];
        $evidenceRefs = $existing['evidence_refs'] ?? [];
        $recommendedActions = $existing['recommended_actions'] ?? [];
        $ruleVersions = is_array($existing['metadata']['rule_versions'] ?? null)
            ? $existing['metadata']['rule_versions']
            : [];
        $confidence = $existing['confidence'] ?? (string) $primary['rule']['default_confidence'];

        foreach ($groupMatches as $match) {
            $rule = $match['rule'];
            $ruleId = (string) $match['rule_id'];
            $ruleIds[] = $ruleId;
            $ruleVersions[$ruleId] = (string) $match['rule_version'];
            foreach ($match['evidence_refs'] as $ref) {
                $evidenceRefs[] = (string) $ref;
            }
            $remediation = trim((string) ($rule['remediation'] ?? ''));
            if ($remediation !== '') {
                $recommendedActions[] = $remediation;
            }
            $candidateConfidence = (string) ($rule['default_confidence'] ?? 'requires_review');
            if ((self::CONFIDENCE_RANK[$candidateConfidence] ?? 0) > (self::CONFIDENCE_RANK[$confidence] ?? 0)) {
                $confidence = $candidateConfidence;
            }
        }

        $ruleIds = array_values(array_unique($ruleIds));
        sort($ruleIds);

        $evidenceRefs = array_values(array_unique($evidenceRefs));
        if (count($evidenceRefs) > self::MAX_EVIDENCE_REFS) {
            $evidenceRefs = array_slice($evidenceRefs, -self::MAX_EVIDENCE_REFS);
        }

        $recommendedActions = array_values(array_unique($recommendedActions));

        $timeline = is_array($existing['timeline'] ?? null) ? $existing['timeline'] : [];
        $timelineEntry = [
            'occurred_at' => $occurredAt,
            'type' => (string) $event['event_type'],
            'summary' => (string) $primary['reason'],
            'event_ref' => $eventId,
        ];
        if (!$this->timelineHasEvent($timeline, $eventId, (string) $event['event_type'])) {
            $timeline[] = $timelineEntry;
            if (count($timeline) > self::MAX_TIMELINE_ENTRIES) {
                $timeline = array_slice($timeline, -self::MAX_TIMELINE_ENTRIES);
            }
        }

        $incidentId = $existing['incident_id'] ?? ('inc_' . bin2hex(random_bytes(10)));
        $createdAt = $existing['created_at'] ?? $occurredAt;
        $title = $existing['title'] ?? (string) $primary['rule']['name'];
        $status = $existing['status'] ?? 'open';

        $metadata = [
            'correlation_key_type' => $corrKeyType,
            'correlation_key_value' => $corrKeyValue,
            'rule_versions' => $ruleVersions,
            'window_seconds' => (int) $primary['window_seconds'],
            'matched_event_count' => (int) $primary['count'],
            'trigger_mode' => (string) ($primary['trigger_mode'] ?? 'threshold'),
        ];

        $incident = [
            'schema_version' => self::SCHEMA_VERSION,
            'incident_id' => $incidentId,
            'application_id' => $applicationId,
            'title' => $title,
            'status' => $status,
            'classification' => $classification,
            'confidence' => $confidence,
            'risk' => $risk,
            'rule_ids' => $ruleIds,
            'evidence_refs' => $evidenceRefs,
            'timeline' => $timeline,
            'recommended_actions' => $recommendedActions,
            'metadata' => $metadata,
            'created_at' => $createdAt,
            'updated_at' => $occurredAt,
        ];

        $this->storage->saveIncident($incident);
        return $incident;
    }

    /**
     * @param list<array<string, mixed>> $timeline
     */
    private function timelineHasEvent(array $timeline, string $eventId, string $eventType): bool
    {
        foreach ($timeline as $entry) {
            if (($entry['event_ref'] ?? null) === $eventId && ($entry['type'] ?? null) === $eventType) {
                return true;
            }
        }
        return false;
    }
}
