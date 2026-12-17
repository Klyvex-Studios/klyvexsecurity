// SPDX-License-Identifier: MPL-2.0
'use strict';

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

/**
 * Bounded in-memory storage adapter for local runtime operation and deterministic testing.
 */
class InMemoryStorageAdapter {
  constructor(maxEventsOrOptions = 1000, maxIncidents = 250) {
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

    this._maxEvents = resolvedMaxEvents;
    this._maxIncidents = resolvedMaxIncidents;
    this._events = [];
    this._incidents = new Map();
  }

  saveEvent(event) {
    this._events.push(structuredClone(event));
    if (this._events.length > this._maxEvents) {
      this._events = this._events.slice(-this._maxEvents);
    }
  }

  getEvents(filters = {}, limit = 100) {
    if (!Number.isInteger(limit) || limit < 1) {
      return [];
    }
    let matched = [];
    for (const event of this._events) {
      if (matchesFilters(event, filters)) {
        matched.push(structuredClone(event));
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
    this._incidents.set(id, structuredClone(incident));
    this._enforceIncidentBound(id);
  }

  getIncident(incidentId) {
    const found = this._incidents.get(incidentId);
    return found ? structuredClone(found) : null;
  }

  findOpenIncident(applicationId, classification, correlationKeyType, correlationKeyValue) {
    const candidates = Array.from(this._incidents.values()).reverse();
    for (const incident of candidates) {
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
        return structuredClone(incident);
      }
    }
    return null;
  }

  getIncidents(filters = {}, limit = 100) {
    if (!Number.isInteger(limit) || limit < 1) {
      return [];
    }
    let matched = [];
    for (const incident of this._incidents.values()) {
      if (matchesFilters(incident, filters)) {
        matched.push(structuredClone(incident));
      }
    }
    if (matched.length > limit) {
      matched = matched.slice(-limit);
    }
    return matched;
  }

  clear() {
    this._events = [];
    this._incidents.clear();
  }

  _enforceIncidentBound(protectedId) {
    while (this._incidents.size > this._maxIncidents) {
      let evictId = null;
      // Prefer evicting oldest closed/resolved incidents first.
      for (const [id, inc] of this._incidents.entries()) {
        if (id === protectedId) {
          continue;
        }
        if (inc.status === 'closed' || inc.status === 'resolved') {
          evictId = id;
          break;
        }
      }
      if (evictId === null) {
        for (const id of this._incidents.keys()) {
          if (id !== protectedId) {
            evictId = id;
            break;
          }
        }
      }
      if (evictId === null) {
        break;
      }
      this._incidents.delete(evictId);
    }
  }
}

module.exports = {
  InMemoryStorageAdapter,
};
