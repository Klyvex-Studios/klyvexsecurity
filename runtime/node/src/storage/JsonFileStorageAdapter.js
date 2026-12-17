// SPDX-License-Identifier: MPL-2.0
'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { StorageError } = require('../errors');
const { isPlainObject } = require('../PrivacyRedactor');

function matchesFilters(record, filters) {
  if (!isPlainObject(filters)) {
    return true;
  }
  for (const [key, expected] of Object.entries(filters)) {
    if (!Object.prototype.hasOwnProperty.call(record, key) || record[key] !== expected) {
      return false;
    }
  }
  return true;
}

function lstatIfExists(targetPath) {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return null;
    }
    throw new StorageError(`Unable to inspect storage path: ${targetPath}`, { cause: err });
  }
}

/**
 * Local-first JSON file storage adapter with atomic writes, bounded retention,
 * and fail-closed validation on unsafe paths or corrupted state.
 */
class JsonFileStorageAdapter {
  static ENVELOPE_SCHEMA_VERSION = '0.1.0';

  constructor(filePath, maxEventsOrOptions = 1000, maxIncidents = 250) {
    let resolvedMaxEvents = maxEventsOrOptions;
    let resolvedMaxIncidents = maxIncidents;

    if (isPlainObject(maxEventsOrOptions)) {
      resolvedMaxEvents = maxEventsOrOptions.maxEvents ?? maxEventsOrOptions.max_events ?? 1000;
      resolvedMaxIncidents =
        maxEventsOrOptions.maxIncidents ?? maxEventsOrOptions.max_incidents ?? 250;
    }

    if (
      !Number.isInteger(resolvedMaxEvents) ||
      resolvedMaxEvents < 1 ||
      !Number.isInteger(resolvedMaxIncidents) ||
      resolvedMaxIncidents < 1
    ) {
      throw new StorageError('maxEvents and maxIncidents must be >= 1.');
    }

    this._filePath = this._validatePath(filePath);
    this._maxEvents = resolvedMaxEvents;
    this._maxIncidents = resolvedMaxIncidents;

    // Fail closed immediately if an existing file is corrupted or malformed.
    if (lstatIfExists(this._filePath) !== null) {
      this._readState();
    }
  }

  saveEvent(event) {
    const state = this._readState();
    state.events.push(structuredClone(event));
    if (state.events.length > this._maxEvents) {
      state.events = state.events.slice(-this._maxEvents);
    }
    this._writeStateAtomic(state);
  }

  getEvents(filters = {}, limit = 100) {
    if (!Number.isInteger(limit) || limit < 1) {
      return [];
    }
    const state = this._readState();
    let matched = [];
    for (const event of state.events) {
      if (isPlainObject(event) && matchesFilters(event, filters)) {
        matched.push(event);
      }
    }
    if (matched.length > limit) {
      matched = matched.slice(-limit);
    }
    return matched;
  }

  saveIncident(incident) {
    const id = typeof incident?.incident_id === 'string' ? incident.incident_id : '';
    if (id === '') {
      throw new StorageError('Incident must contain a non-empty incident_id.');
    }

    const state = this._readState();
    const indexed = new Map();
    for (const existing of state.incidents) {
      if (isPlainObject(existing) && typeof existing.incident_id === 'string') {
        indexed.set(existing.incident_id, existing);
      }
    }
    indexed.set(id, structuredClone(incident));

    while (indexed.size > this._maxIncidents) {
      let evictId = null;
      for (const [candId, cand] of indexed.entries()) {
        if (candId === id) {
          continue;
        }
        if (cand.status === 'closed' || cand.status === 'resolved') {
          evictId = candId;
          break;
        }
      }
      if (evictId === null) {
        for (const candId of indexed.keys()) {
          if (candId !== id) {
            evictId = candId;
            break;
          }
        }
      }
      if (evictId === null) {
        break;
      }
      indexed.delete(evictId);
    }

    state.incidents = Array.from(indexed.values());
    this._writeStateAtomic(state);
  }

  getIncident(incidentId) {
    const state = this._readState();
    for (const incident of state.incidents) {
      if (isPlainObject(incident) && incident.incident_id === incidentId) {
        return incident;
      }
    }
    return null;
  }

  findOpenIncident(applicationId, classification, correlationKeyType, correlationKeyValue) {
    const state = this._readState();
    const candidates = state.incidents.slice().reverse();
    for (const incident of candidates) {
      if (!isPlainObject(incident)) {
        continue;
      }
      if (incident.application_id !== applicationId) {
        continue;
      }
      if (incident.classification !== classification) {
        continue;
      }
      if (incident.status !== 'open' && incident.status !== 'investigating') {
        continue;
      }
      const meta = isPlainObject(incident.metadata) ? incident.metadata : {};
      if (
        meta.correlation_key_type === correlationKeyType &&
        meta.correlation_key_value === correlationKeyValue
      ) {
        return incident;
      }
    }
    return null;
  }

  getIncidents(filters = {}, limit = 100) {
    if (!Number.isInteger(limit) || limit < 1) {
      return [];
    }
    const state = this._readState();
    let matched = [];
    for (const incident of state.incidents) {
      if (isPlainObject(incident) && matchesFilters(incident, filters)) {
        matched.push(incident);
      }
    }
    if (matched.length > limit) {
      matched = matched.slice(-limit);
    }
    return matched;
  }

  clear() {
    this._writeStateAtomic({
      schema_version: JsonFileStorageAdapter.ENVELOPE_SCHEMA_VERSION,
      events: [],
      incidents: [],
    });
  }

  getFilePath() {
    return this._filePath;
  }

  _validatePath(rawPath) {
    if (typeof rawPath !== 'string') {
      throw new StorageError('Storage file path must be a non-empty string.');
    }
    const trimmed = rawPath.trim();
    if (trimmed === '' || trimmed.includes('\0')) {
      throw new StorageError(
        'Storage file path must be non-empty and must not contain NUL bytes.'
      );
    }

    // Reject path traversal segments fail-closed.
    const normalizedSlashes = trimmed.replace(/\\/g, '/');
    for (const seg of normalizedSlashes.split('/')) {
      if (seg === '..') {
        throw new StorageError(
          'Storage file path must not contain parent-directory traversal ("..").'
        );
      }
    }

    if (!trimmed.toLowerCase().endsWith('.json')) {
      throw new StorageError('JsonFileStorageAdapter requires a ".json" file extension.');
    }

    const targetStat = lstatIfExists(trimmed);
    if (targetStat !== null) {
      if (targetStat.isSymbolicLink()) {
        throw new StorageError('Storage file path must not be a symbolic link.');
      }
      if (targetStat.isDirectory()) {
        throw new StorageError('Storage file path points to a directory, not a file.');
      }
    }

    const parent = path.dirname(trimmed);
    const parentStat = lstatIfExists(parent);
    if (parentStat !== null) {
      if (parentStat.isSymbolicLink()) {
        throw new StorageError('Storage parent directory must not be a symbolic link.');
      }
      if (!parentStat.isDirectory()) {
        throw new StorageError(`Storage parent path is not a directory: ${parent}`);
      }
    } else {
      try {
        fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
      } catch (err) {
        throw new StorageError(`Unable to create storage directory: ${parent}`, { cause: err });
      }
    }

    return trimmed;
  }

  _readState() {
    const stat = lstatIfExists(this._filePath);
    if (stat === null) {
      return {
        schema_version: JsonFileStorageAdapter.ENVELOPE_SCHEMA_VERSION,
        events: [],
        incidents: [],
      };
    }
    if (stat.isSymbolicLink()) {
      throw new StorageError('Storage file became a symbolic link; failing closed.');
    }

    let contents;
    try {
      contents = fs.readFileSync(this._filePath, 'utf8');
    } catch (err) {
      throw new StorageError(`Failed to read storage file: ${this._filePath}`, { cause: err });
    }

    if (contents.trim() === '') {
      throw new StorageError('Storage file is empty or corrupted; failing closed.');
    }

    let decoded;
    try {
      decoded = JSON.parse(contents);
    } catch (err) {
      throw new StorageError(`Corrupted JSON in storage file: ${err.message}`, { cause: err });
    }

    if (
      !isPlainObject(decoded) ||
      !Array.isArray(decoded.events) ||
      !Array.isArray(decoded.incidents)
    ) {
      throw new StorageError('Storage file has invalid envelope structure; failing closed.');
    }

    return {
      schema_version:
        typeof decoded.schema_version === 'string'
          ? decoded.schema_version
          : JsonFileStorageAdapter.ENVELOPE_SCHEMA_VERSION,
      events: decoded.events,
      incidents: decoded.incidents,
    };
  }

  _writeStateAtomic(state) {
    const targetStat = lstatIfExists(this._filePath);
    if (targetStat !== null && targetStat.isSymbolicLink()) {
      throw new StorageError('Refusing to write to a symbolic link storage path.');
    }

    let encoded;
    try {
      encoded = JSON.stringify(state, null, 2) + '\n';
    } catch (err) {
      throw new StorageError(`Failed to encode storage state to JSON: ${err.message}`, {
        cause: err,
      });
    }

    const parent = path.dirname(this._filePath);
    const tmpPath = path.join(
      parent,
      `.${path.basename(this._filePath)}.tmp.${crypto.randomBytes(8).toString('hex')}`
    );

    let fd = null;
    try {
      fd = fs.openSync(tmpPath, 'wx', 0o600);
      fs.writeFileSync(fd, encoded, 'utf8');
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = null;
      try {
        fs.chmodSync(tmpPath, 0o600);
      } catch {
        // Best-effort on platforms where POSIX mode bits are not enforced (e.g., Windows).
      }
      fs.renameSync(tmpPath, this._filePath);
    } catch (err) {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // Ignore close cleanup failure.
        }
      }
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore temp file cleanup failure.
      }
      if (err instanceof StorageError) {
        throw err;
      }
      throw new StorageError(`Atomic write failed for storage file: ${this._filePath}`, {
        cause: err,
      });
    }
  }
}

module.exports = {
  JsonFileStorageAdapter,
};
