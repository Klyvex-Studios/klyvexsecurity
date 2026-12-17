// SPDX-License-Identifier: MPL-2.0
'use strict';

const crypto = require('node:crypto');
const { ShieldError } = require('./errors');
const { EventNormalizer } = require('./EventNormalizer');
const { isPlainObject } = require('./PrivacyRedactor');

const ALLOWED_STATUSES = Object.freeze(['open', 'investigating', 'resolved', 'closed']);
const ALLOWED_STATUS_SET = new Set(ALLOWED_STATUSES);

const CONFIDENCE_RANK = Object.freeze({
  requires_review: 0,
  possible: 1,
  likely: 2,
  confirmed: 3,
});

/**
 * Deterministic incident lifecycle manager producing incidents strictly conforming
 * to specification/incident.schema.json.
 */
class IncidentManager {
  static SCHEMA_VERSION = '0.1.0';
  static MAX_EVIDENCE_REFS = 100;
  static MAX_TIMELINE_ENTRIES = 50;
  static ALLOWED_STATUSES = ALLOWED_STATUSES;

  constructor(storage, riskScorer) {
    this._storage = storage;
    this._riskScorer = riskScorer;
  }

  processMatches(event, matches) {
    if (!Array.isArray(matches) || matches.length === 0) {
      return [];
    }

    // Group matches by (classification, correlation_key_type, correlation_key_value)
    // so related rule triggers coalesce into one explainable incident.
    const groups = new Map();
    for (const match of matches) {
      const groupKey = `${match.classification}|${match.correlation_key_type}|${match.correlation_key_value}`;
      if (!groups.has(groupKey)) {
        groups.set(groupKey, []);
      }
      groups.get(groupKey).push(match);
    }

    const incidents = [];
    for (const groupMatches of groups.values()) {
      incidents.push(this._upsertIncident(event, groupMatches));
    }

    return incidents;
  }

  updateStatus(incidentId, newStatus, summary = null, occurredAt = null) {
    if (typeof newStatus !== 'string' || !ALLOWED_STATUS_SET.has(newStatus)) {
      throw new ShieldError(`Invalid incident status "${String(newStatus)}".`);
    }

    const incident = this._storage.getIncident(incidentId);
    if (incident === null) {
      throw new ShieldError(`Incident "${String(incidentId)}" not found.`);
    }

    const timestamp = occurredAt || EventNormalizer.formatUtcTimestamp(new Date());
    const oldStatus = String(incident.status);
    incident.status = newStatus;
    incident.updated_at = timestamp;

    const entrySummary =
      typeof summary === 'string' && summary.trim() !== ''
        ? summary.trim()
        : `Incident status changed from ${oldStatus} to ${newStatus}.`;

    incident.timeline.push({
      occurred_at: timestamp,
      type: 'incident.status_changed',
      summary: entrySummary,
      event_ref: null,
    });
    if (incident.timeline.length > IncidentManager.MAX_TIMELINE_ENTRIES) {
      incident.timeline = incident.timeline.slice(-IncidentManager.MAX_TIMELINE_ENTRIES);
    }

    this._storage.saveIncident(incident);
    return incident;
  }

  _upsertIncident(event, groupMatches) {
    const primary = groupMatches[0];
    const applicationId = String(event.application_id);
    const classification = String(primary.classification);
    const corrKeyType = String(primary.correlation_key_type);
    const corrKeyValue = String(primary.correlation_key_value);
    const occurredAt = String(event.occurred_at);
    const eventId = String(event.event_id);

    const existing = this._storage.findOpenIncident(
      applicationId,
      classification,
      corrKeyType,
      corrKeyValue
    );

    const risk = this._riskScorer.calculate(
      groupMatches,
      occurredAt,
      existing ? existing.risk : null
    );

    const ruleIdSet = new Set(existing && Array.isArray(existing.rule_ids) ? existing.rule_ids : []);
    const evidenceRefSet = new Set(
      existing && Array.isArray(existing.evidence_refs) ? existing.evidence_refs : []
    );
    const recommendedActionSet = new Set(
      existing && Array.isArray(existing.recommended_actions)
        ? existing.recommended_actions
        : []
    );
    const ruleVersions =
      existing &&
      isPlainObject(existing.metadata) &&
      isPlainObject(existing.metadata.rule_versions)
        ? { ...existing.metadata.rule_versions }
        : {};
    let confidence =
      existing && typeof existing.confidence === 'string'
        ? existing.confidence
        : String(primary.rule.default_confidence);

    for (const match of groupMatches) {
      const rule = match.rule;
      const ruleId = String(match.rule_id);
      ruleIdSet.add(ruleId);
      ruleVersions[ruleId] = String(match.rule_version);
      for (const ref of match.evidence_refs) {
        evidenceRefSet.add(String(ref));
      }
      const remediation = String(rule.remediation || '').trim();
      if (remediation !== '') {
        recommendedActionSet.add(remediation);
      }
      const candidateConfidence = String(rule.default_confidence || 'requires_review');
      if (
        (CONFIDENCE_RANK[candidateConfidence] ?? 0) > (CONFIDENCE_RANK[confidence] ?? 0)
      ) {
        confidence = candidateConfidence;
      }
    }

    const ruleIds = Array.from(ruleIdSet).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    let evidenceRefs = Array.from(evidenceRefSet);
    if (evidenceRefs.length > IncidentManager.MAX_EVIDENCE_REFS) {
      evidenceRefs = evidenceRefs.slice(-IncidentManager.MAX_EVIDENCE_REFS);
    }

    const recommendedActions = Array.from(recommendedActionSet);

    let timeline =
      existing && Array.isArray(existing.timeline) ? structuredClone(existing.timeline) : [];
    const timelineEntry = {
      occurred_at: occurredAt,
      type: String(event.event_type),
      summary: String(primary.reason),
      event_ref: eventId,
    };
    if (!this._timelineHasEvent(timeline, eventId, String(event.event_type))) {
      timeline.push(timelineEntry);
      if (timeline.length > IncidentManager.MAX_TIMELINE_ENTRIES) {
        timeline = timeline.slice(-IncidentManager.MAX_TIMELINE_ENTRIES);
      }
    }

    const incidentId =
      existing && typeof existing.incident_id === 'string'
        ? existing.incident_id
        : 'inc_' + crypto.randomBytes(10).toString('hex');
    const createdAt =
      existing && typeof existing.created_at === 'string' ? existing.created_at : occurredAt;
    const title =
      existing && typeof existing.title === 'string' ? existing.title : String(primary.rule.name);
    const status = existing && typeof existing.status === 'string' ? existing.status : 'open';

    const metadata = {
      correlation_key_type: corrKeyType,
      correlation_key_value: corrKeyValue,
      rule_versions: ruleVersions,
      window_seconds: Number(primary.window_seconds),
      matched_event_count: Number(primary.count),
      trigger_mode: String(primary.trigger_mode || 'threshold'),
    };

    const incident = {
      schema_version: IncidentManager.SCHEMA_VERSION,
      incident_id: incidentId,
      application_id: applicationId,
      title,
      status,
      classification,
      confidence,
      risk,
      rule_ids: ruleIds,
      evidence_refs: evidenceRefs,
      timeline,
      recommended_actions: recommendedActions,
      metadata,
      created_at: createdAt,
      updated_at: occurredAt,
    };

    this._storage.saveIncident(incident);
    return incident;
  }

  _timelineHasEvent(timeline, eventId, eventType) {
    for (const entry of timeline) {
      if (entry && entry.event_ref === eventId && entry.type === eventType) {
        return true;
      }
    }
    return false;
  }
}

module.exports = {
  IncidentManager,
};
