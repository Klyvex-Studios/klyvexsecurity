<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

namespace Klyvex\Shield\Storage;

use Klyvex\Shield\Exception\StorageException;

/**
 * Local-first JSON file storage adapter with atomic writes, bounded retention,
 * and fail-closed validation on unsafe paths or corrupted state.
 */
final class JsonFileStorageAdapter implements StorageAdapterInterface
{
    public const ENVELOPE_SCHEMA_VERSION = '0.1.0';

    private string $filePath;
    private int $maxEvents;
    private int $maxIncidents;

    public function __construct(string $filePath, int $maxEvents = 1000, int $maxIncidents = 250)
    {
        if ($maxEvents < 1 || $maxIncidents < 1) {
            throw new StorageException('maxEvents and maxIncidents must be >= 1.');
        }

        $this->filePath = $this->validatePath($filePath);
        $this->maxEvents = $maxEvents;
        $this->maxIncidents = $maxIncidents;

        // Fail closed immediately if an existing file is corrupted or malformed.
        if (file_exists($this->filePath)) {
            $this->readState();
        }
    }

    public function saveEvent(array $event): void
    {
        $state = $this->readState();
        $state['events'][] = $event;
        if (count($state['events']) > $this->maxEvents) {
            $state['events'] = array_slice($state['events'], -$this->maxEvents);
        }
        $this->writeStateAtomic($state);
    }

    public function getEvents(array $filters = [], int $limit = 100): array
    {
        if ($limit < 1) {
            return [];
        }
        $state = $this->readState();
        $matched = [];
        foreach ($state['events'] as $event) {
            if (is_array($event) && $this->matchesFilters($event, $filters)) {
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

        $state = $this->readState();
        $indexed = [];
        foreach ($state['incidents'] as $existing) {
            if (is_array($existing) && isset($existing['incident_id'])) {
                $indexed[(string) $existing['incident_id']] = $existing;
            }
        }
        $indexed[$id] = $incident;

        while (count($indexed) > $this->maxIncidents) {
            $evictId = null;
            foreach ($indexed as $candId => $cand) {
                if ($candId === $id) {
                    continue;
                }
                if (in_array($cand['status'] ?? '', ['closed', 'resolved'], true)) {
                    $evictId = $candId;
                    break;
                }
            }
            if ($evictId === null) {
                foreach (array_keys($indexed) as $candId) {
                    if ($candId !== $id) {
                        $evictId = $candId;
                        break;
                    }
                }
            }
            if ($evictId === null) {
                break;
            }
            unset($indexed[$evictId]);
        }

        $state['incidents'] = array_values($indexed);
        $this->writeStateAtomic($state);
    }

    public function getIncident(string $incidentId): ?array
    {
        $state = $this->readState();
        foreach ($state['incidents'] as $incident) {
            if (is_array($incident) && ($incident['incident_id'] ?? null) === $incidentId) {
                return $incident;
            }
        }
        return null;
    }

    public function findOpenIncident(
        string $applicationId,
        string $classification,
        string $correlationKeyType,
        string $correlationKeyValue
    ): ?array {
        $state = $this->readState();
        $candidates = array_reverse($state['incidents']);
        foreach ($candidates as $incident) {
            if (!is_array($incident)) {
                continue;
            }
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
        $state = $this->readState();
        $matched = [];
        foreach ($state['incidents'] as $incident) {
            if (is_array($incident) && $this->matchesFilters($incident, $filters)) {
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
        $this->writeStateAtomic([
            'schema_version' => self::ENVELOPE_SCHEMA_VERSION,
            'events' => [],
            'incidents' => [],
        ]);
    }

    public function getFilePath(): string
    {
        return $this->filePath;
    }

    private function validatePath(string $rawPath): string
    {
        $trimmed = trim($rawPath);
        if ($trimmed === '' || str_contains($trimmed, "\0")) {
            throw new StorageException('Storage file path must be non-empty and must not contain NUL bytes.');
        }

        // Reject path traversal segments fail-closed.
        $normalizedSlashes = str_replace('\\', '/', $trimmed);
        $segments = explode('/', $normalizedSlashes);
        foreach ($segments as $seg) {
            if ($seg === '..') {
                throw new StorageException('Storage file path must not contain parent-directory traversal ("..").');
            }
        }

        if (!str_ends_with(strtolower($trimmed), '.json')) {
            throw new StorageException('JsonFileStorageAdapter requires a ".json" file extension.');
        }

        if (is_link($trimmed)) {
            throw new StorageException('Storage file path must not be a symbolic link.');
        }

        if (is_dir($trimmed)) {
            throw new StorageException('Storage file path points to a directory, not a file.');
        }

        $parent = dirname($trimmed);
        if (is_link($parent)) {
            throw new StorageException('Storage parent directory must not be a symbolic link.');
        }
        if (!is_dir($parent)) {
            if (!@mkdir($parent, 0700, true) && !is_dir($parent)) {
                throw new StorageException(sprintf('Unable to create storage directory: %s', $parent));
            }
        }

        return $trimmed;
    }

    /**
     * @return array{schema_version: string, events: list<array<string, mixed>>, incidents: list<array<string, mixed>>}
     */
    private function readState(): array
    {
        if (is_link($this->filePath)) {
            throw new StorageException('Storage file became a symbolic link; failing closed.');
        }

        if (!file_exists($this->filePath)) {
            return [
                'schema_version' => self::ENVELOPE_SCHEMA_VERSION,
                'events' => [],
                'incidents' => [],
            ];
        }

        $contents = @file_get_contents($this->filePath);
        if ($contents === false) {
            throw new StorageException(sprintf('Failed to read storage file: %s', $this->filePath));
        }

        if (trim($contents) === '') {
            throw new StorageException('Storage file is empty or corrupted; failing closed.');
        }

        try {
            $decoded = json_decode($contents, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new StorageException('Corrupted JSON in storage file: ' . $e->getMessage(), 0, $e);
        }

        if (!is_array($decoded)
            || !isset($decoded['events'], $decoded['incidents'])
            || !is_array($decoded['events'])
            || !is_array($decoded['incidents'])
            || !array_is_list($decoded['events'])
            || !array_is_list($decoded['incidents'])
        ) {
            throw new StorageException('Storage file has invalid envelope structure; failing closed.');
        }

        return [
            'schema_version' => is_string($decoded['schema_version'] ?? null)
                ? $decoded['schema_version']
                : self::ENVELOPE_SCHEMA_VERSION,
            'events' => $decoded['events'],
            'incidents' => $decoded['incidents'],
        ];
    }

    /**
     * @param array{schema_version: string, events: list<array<string, mixed>>, incidents: list<array<string, mixed>>} $state
     */
    private function writeStateAtomic(array $state): void
    {
        if (is_link($this->filePath)) {
            throw new StorageException('Refusing to write to a symbolic link storage path.');
        }

        try {
            $encoded = json_encode(
                $state,
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR
            ) . "\n";
        } catch (\JsonException $e) {
            throw new StorageException('Failed to encode storage state to JSON: ' . $e->getMessage(), 0, $e);
        }

        $parent = dirname($this->filePath);
        $tmpPath = $parent . DIRECTORY_SEPARATOR . '.' . basename($this->filePath) . '.tmp.' . bin2hex(random_bytes(8));

        $handle = @fopen($tmpPath, 'xb');
        if ($handle === false) {
            throw new StorageException(sprintf('Unable to create temporary storage file in %s.', $parent));
        }

        try {
            $written = fwrite($handle, $encoded);
            if ($written === false || $written !== strlen($encoded)) {
                throw new StorageException('Incomplete write to temporary storage file.');
            }
            if (!fflush($handle)) {
                throw new StorageException('Failed to flush temporary storage file.');
            }
        } catch (\Throwable $e) {
            fclose($handle);
            @unlink($tmpPath);
            if ($e instanceof StorageException) {
                throw $e;
            }
            throw new StorageException('Failed writing temporary storage file.', 0, $e);
        }

        fclose($handle);
        @chmod($tmpPath, 0600);

        if (!@rename($tmpPath, $this->filePath)) {
            @unlink($tmpPath);
            throw new StorageException(sprintf('Atomic rename failed for storage file: %s', $this->filePath));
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
