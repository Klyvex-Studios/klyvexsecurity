<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield\Storage;

/**
 * Local-first storage adapter contract for normalized runtime events and incidents.
 */
interface StorageAdapterInterface
{
    /**
     * Persist a normalized event record (subject to bounded retention).
     *
     * @param array<string, mixed> $event
     */
    public function saveEvent(array $event): void;

    /**
     * Query persisted events with optional equality filters.
     *
     * @param array<string, mixed> $filters
     * @return list<array<string, mixed>>
     */
    public function getEvents(array $filters = [], int $limit = 100): array;

    /**
     * Insert or update an incident record (subject to bounded retention).
     *
     * @param array<string, mixed> $incident
     */
    public function saveIncident(array $incident): void;

    /**
     * Fetch a single incident by incident_id.
     *
     * @return array<string, mixed>|null
     */
    public function getIncident(string $incidentId): ?array;

    /**
     * Locate an existing open/investigating incident for the same correlation tuple.
     *
     * @return array<string, mixed>|null
     */
    public function findOpenIncident(
        string $applicationId,
        string $classification,
        string $correlationKeyType,
        string $correlationKeyValue
    ): ?array;

    /**
     * Query persisted incidents with optional equality filters.
     *
     * @param array<string, mixed> $filters
     * @return list<array<string, mixed>>
     */
    public function getIncidents(array $filters = [], int $limit = 100): array;

    /**
     * Clear all stored events and incidents.
     */
    public function clear(): void;
}
