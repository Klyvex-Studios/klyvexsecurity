<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield\Storage;

use Klyvex\Shield\Exception\StorageException;

/**
 * Bounded in-memory storage adapter for local runtime operation and deterministic testing.
 */
final class InMemoryStorageAdapter implements StorageAdapterInterface
{
    private int $maxEvents;
    private int $maxIncidents;

    /** @var list<array<string, mixed>> */
    private array $events = [];

    /** @var array<string, array<string, mixed>> */
    private array $incidents = [];

    public function __construct(int $maxEvents = 1000, int $maxIncidents = 250)
    {
        if ($maxEvents < 1 || $maxIncidents < 1) {
            throw new StorageException('maxEvents and maxIncidents must be >= 1.');
        }
        $this->maxEvents = $maxEvents;
        $this->maxIncidents = $maxIncidents;
    }

    public function saveEvent(array $event): void
    {
        $this->events[] = $event;
        if (count($this->events) > $this->maxEvents) {
            $this->events = array_slice($this->events, -$this->maxEvents);
        }
    }

    public function getEvents(array $filters = [], int $limit = 100): array
    {
        if ($limit < 1) {
            return [];
        }
        $matched = [];
        foreach ($this->events as $event) {
            if ($this->matchesFilters($event, $filters)) {
                $matched[] = $event;
            }
        }
        if (count($matched) > $limit) {
            $matched = array_slice($matched, -$limit);
        }
        return $matched;
    }

    public function saveIncident(array $incident): void
    {
        $id = (string) ($incident['incident_id'] ?? '');
        if ($id === '') {
            throw new StorageException('Incident must contain a non-empty incident_id.');
        }
        $this->incidents[$id] = $incident;
        $this->enforceIncidentBound($id);
    }

    public function getIncident(string $incidentId): ?array
    {
        return $this->incidents[$incidentId] ?? null;
    }

    public function findOpenIncident(
        string $applicationId,
        string $classification,
        string $correlationKeyType,
        string $correlationKeyValue
    ): ?array {
        $candidates = array_reverse(array_values($this->incidents));
        foreach ($candidates as $incident) {
            if (($incident['application_id'] ?? null) !== $applicationId) {
                continue;
            }
            if (($incident['classification'] ?? null) !== $classification) {
                continue;
            }
            if (!in_array($incident['status'] ?? '', ['open', 'investigating'], true)) {
                continue;
            }
            $meta = is_array($incident['metadata'] ?? null) ? $incident['metadata'] : [];
            if (($meta['correlation_key_type'] ?? null) === $correlationKeyType
                && ($meta['correlation_key_value'] ?? null) === $correlationKeyValue
            ) {
                return $incident;
            }
        }
        return null;
    }

    public function getIncidents(array $filters = [], int $limit = 100): array
    {
        if ($limit < 1) {
            return [];
        }
        $matched = [];
        foreach ($this->incidents as $incident) {
            if ($this->matchesFilters($incident, $filters)) {
                $matched[] = $incident;
            }
        }
        if (count($matched) > $limit) {
            $matched = array_slice($matched, -$limit);
        }
        return $matched;
    }

    public function clear(): void
    {
        $this->events = [];
        $this->incidents = [];
    }

    private function enforceIncidentBound(string $protectedId): void
    {
        while (count($this->incidents) > $this->maxIncidents) {
            $evictId = null;
            // Prefer evicting oldest closed/resolved incidents first.
            foreach ($this->incidents as $id => $inc) {
                if ($id === $protectedId) {
                    continue;
                }
                if (in_array($inc['status'] ?? '', ['closed', 'resolved'], true)) {
                    $evictId = $id;
                    break;
                }
            }
            if ($evictId === null) {
                foreach (array_keys($this->incidents) as $id) {
                    if ($id !== $protectedId) {
                        $evictId = $id;
                        break;
                    }
                }
            }
            if ($evictId === null) {
                break;
            }
            unset($this->incidents[$evictId]);
        }
    }

    /**
     * @param array<string, mixed> $record
     * @param array<string, mixed> $filters
     */
    private function matchesFilters(array $record, array $filters): bool
    {
        foreach ($filters as $key => $expected) {
            if (!array_key_exists($key, $record) || $record[$key] !== $expected) {
                return false;
            }
        }
        return true;
    }
}
