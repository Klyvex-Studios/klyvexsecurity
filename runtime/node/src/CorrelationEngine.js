// SPDX-License-Identifier: MPL-2.0
'use strict';

const { ShieldError } = require('./errors');
const { EventNormalizer } = require('./EventNormalizer');
const { isPlainObject } = require('./PrivacyRedactor');

/**
 * Bounded sliding-window correlation engine with strict memory caps
 * and deterministic rule evaluation matching runtime/php/src/CorrelationEngine.php.
 */
class CorrelationEngine {
  static HARD_MAX_KEYS_PER_RULE = 100000;
  static HARD_MAX_EVENTS_PER_BUCKET = 1000;
  static HARD_MAX_TRACKED_SESSIONS = 100000;

  constructor(
    rules,
    maxKeysPerRule = 1000,
    maxEventsPerBucket = 100,
    maxTrackedSessions = 1000
  ) {
    if (
      !Number.isInteger(maxKeysPerRule) ||
      maxKeysPerRule < 1 ||
      maxKeysPerRule > CorrelationEngine.HARD_MAX_KEYS_PER_RULE
    ) {
      throw new ShieldError(
        `maxKeysPerRule must be between 1 and ${CorrelationEngine.HARD_MAX_KEYS_PER_RULE}.`
      );
    }
    if (
      !Number.isInteger(maxEventsPerBucket) ||
      maxEventsPerBucket < 1 ||
      maxEventsPerBucket > CorrelationEngine.HARD_MAX_EVENTS_PER_BUCKET
    ) {
      throw new ShieldError(
        `maxEventsPerBucket must be between 1 and ${CorrelationEngine.HARD_MAX_EVENTS_PER_BUCKET}.`
      );
    }
    if (
      !Number.isInteger(maxTrackedSessions) ||
      maxTrackedSessions < 1 ||
      maxTrackedSessions > CorrelationEngine.HARD_MAX_TRACKED_SESSIONS
    ) {
      throw new ShieldError(
        `maxTrackedSessions must be between 1 and ${CorrelationEngine.HARD_MAX_TRACKED_SESSIONS}.`
      );
    }

    this._rules = rules;
    this._maxKeysPerRule = maxKeysPerRule;
    this._maxEventsPerBucket = maxEventsPerBucket;
    this._maxTrackedSessions = maxTrackedSessions;

    // Map<ruleId, Map<bucketKey, Array<{ts: number, event_id: string}>>>
    // JS Map preserves insertion order, enabling O(1) LRU updates matching PHP arrays.
    this._buckets = new Map();
    // Map<stateKey, Object>
    this._sessions = new Map();
  }

  evaluate(event) {
    const nowTs = EventNormalizer.parseTimestampToUnix(String(event.occurred_at));
    const eventType = String(event.event_type);

    const matches = [];
    for (const rule of this._rules) {
      if (rule.enabled_by_default !== true) {
        continue;
      }
      const conditions = rule.conditions;
      if (!conditions.event_types.includes(eventType)) {
        continue;
      }

      const mode = String(conditions.mode || 'threshold');
      let match;
      if (mode === 'session_anomaly') {
        match = this._evaluateSessionAnomalyRule(rule, event, nowTs);
      } else if (mode === 'distinct_target_threshold') {
        match = this._evaluateDistinctTargetRule(rule, event, nowTs);
      } else {
        match = this._evaluateThresholdRule(rule, event, nowTs);
      }

      if (match !== null) {
        matches.push(match);
      }
    }

    return matches;
  }

  getStats() {
    const keysByRule = {};
    let totalKeys = 0;
    let totalEvents = 0;

    for (const [ruleId, ruleBuckets] of this._buckets.entries()) {
      const countKeys = ruleBuckets.size;
      keysByRule[ruleId] = countKeys;
      totalKeys += countKeys;
      for (const entries of ruleBuckets.values()) {
        totalEvents += entries.length;
      }
    }

    return {
      rules_loaded: this._rules.length,
      tracked_keys_by_rule: keysByRule,
      total_tracked_keys: totalKeys,
      total_tracked_events: totalEvents,
      tracked_sessions: this._sessions.size,
      limits: {
        max_keys_per_rule: this._maxKeysPerRule,
        max_events_per_bucket: this._maxEventsPerBucket,
        max_tracked_sessions: this._maxTrackedSessions,
      },
    };
  }

  _matchesEventFilters(conditions, event) {
    if (conditions.required_status_class !== undefined) {
      if ((event.status_class ?? null) !== conditions.required_status_class) {
        return false;
      }
    }
    if (Array.isArray(conditions.required_methods)) {
      const method = typeof event.method === 'string' ? event.method.toUpperCase() : '';
      if (!conditions.required_methods.includes(method)) {
        return false;
      }
    }
    if (Array.isArray(conditions.route_prefixes)) {
      const route = event.route;
      if (typeof route !== 'string' || route === '') {
        return false;
      }
      if (!conditions.route_prefixes.some((prefix) => route.startsWith(prefix))) {
        return false;
      }
    }
    if (conditions.require_feature_false !== undefined) {
      const features = isPlainObject(event.features) ? event.features : {};
      if (features[conditions.require_feature_false] !== false) {
        return false;
      }
    }
    return true;
  }

  _evaluateThresholdRule(rule, event, nowTs) {
    const conditions = rule.conditions;
    if (!this._matchesEventFilters(conditions, event)) {
      return null;
    }
    const ruleId = String(rule.id);
    const threshold = conditions.threshold;
    const windowSeconds = conditions.window_seconds;
    const correlationKeys = conditions.correlation_keys;
    const appId = String(event.application_id);
    const eventId = String(event.event_id);

    let bestMatch = null;

    for (const keyType of correlationKeys) {
      const keyValue = event[keyType];
      if (typeof keyValue !== 'string' || keyValue === '') {
        continue;
      }

      const bucketKey = `${appId}|${keyType}:${keyValue}`;
      const entries = this._recordInBucket(ruleId, bucketKey, nowTs, eventId, windowSeconds);
      const count = entries.length;

      if (count >= threshold) {
        if (bestMatch === null || count > bestMatch.count) {
          const evidenceRefs = this._entriesToEvidenceRefs(entries);
          bestMatch = {
            rule,
            rule_id: ruleId,
            rule_version: String(rule.version),
            classification: String(conditions.classification || rule.category),
            correlation_key_type: keyType,
            correlation_key_value: keyValue,
            count,
            threshold,
            window_seconds: windowSeconds,
            evidence_refs: evidenceRefs,
            trigger_mode: 'threshold',
            reason: `Rule ${ruleId} (v${rule.version}) matched: ${count} ${event.event_type} events for ${keyType} within ${windowSeconds}s window (threshold: ${threshold}).`,
          };
        }
      }
    }

    return bestMatch;
  }

  _evaluateSessionAnomalyRule(rule, event, nowTs) {
    const ruleId = String(rule.id);
    const conditions = rule.conditions;
    const threshold = conditions.threshold;
    const windowSeconds = conditions.window_seconds;
    const eventType = String(event.event_type);
    const appId = String(event.application_id);
    const eventId = String(event.event_id);
    const sessionKey =
      typeof event.session_key === 'string' && event.session_key !== ''
        ? event.session_key
        : null;
    const features = isPlainObject(event.features) ? event.features : {};

    // Path 1: Rapid session invalidation burst.
    if (eventType === 'session.invalidated') {
      if (sessionKey !== null) {
        this._removeSessionState(`${appId}|${sessionKey}`);
      }
      const match = this._evaluateThresholdRule(rule, event, nowTs);
      if (match !== null) {
        match.trigger_mode = 'rapid_invalidation';
        match.reason = `Rule ${ruleId} (v${rule.version}) matched: rapid session invalidation burst (${match.count} events for ${match.correlation_key_type} within ${windowSeconds}s, threshold: ${threshold}).`;
      }
      return match;
    }

    // Path 2: Session lifecycle tracking for missing rotation after authentication.
    if (sessionKey === null) {
      return null;
    }

    const stateKey = `${appId}|${sessionKey}`;
    this._pruneExpiredSessions(nowTs, windowSeconds);
    const state = this._sessions.get(stateKey) || null;

    if (eventType === 'session.created') {
      this._touchSessionState(stateKey, {
        created_at: nowTs,
        created_event_id: eventId,
        auth_at: null,
        auth_event_id: null,
        rotated_after_auth: false,
        awaiting_rotation: false,
        last_seen_at: nowTs,
      });
      return null;
    }

    if (eventType === 'session.rotated') {
      const updated = state
        ? { ...state }
        : {
            created_at: nowTs,
            created_event_id: null,
            auth_at: null,
            auth_event_id: null,
          };
      updated.rotated_after_auth = true;
      updated.awaiting_rotation = false;
      updated.last_seen_at = nowTs;
      this._touchSessionState(stateKey, updated);
      return null;
    }

    if (eventType === 'auth.login_success' || eventType === 'admin.auth_success') {
      const explicitlyRotated =
        Object.prototype.hasOwnProperty.call(features, 'session_rotated')
          ? features.session_rotated
          : null;
      const wasPreCreated = state !== null && state.created_at !== null;

      const newState = {
        created_at: state && state.created_at !== null ? state.created_at : nowTs,
        created_event_id: state ? state.created_event_id : null,
        auth_at: nowTs,
        auth_event_id: eventId,
        rotated_after_auth: explicitlyRotated === true,
        awaiting_rotation:
          explicitlyRotated !== true && (wasPreCreated || explicitlyRotated === false),
        last_seen_at: nowTs,
      };
      this._touchSessionState(stateKey, newState);

      if (explicitlyRotated === false) {
        const refs = [];
        if (typeof newState.created_event_id === 'string') {
          refs.push(`event:${newState.created_event_id}`);
        }
        refs.push(`event:${eventId}`);
        return this._buildSessionRotationMatch(
          rule,
          sessionKey,
          Array.from(new Set(refs)),
          windowSeconds
        );
      }

      return null;
    }

    if (
      eventType === 'admin.action' &&
      state !== null &&
      state.awaiting_rotation === true &&
      state.rotated_after_auth === false
    ) {
      const updatedState = { ...state, last_seen_at: nowTs };
      this._touchSessionState(stateKey, updatedState);

      const refs = [];
      if (typeof updatedState.created_event_id === 'string') {
        refs.push(`event:${updatedState.created_event_id}`);
      }
      if (typeof updatedState.auth_event_id === 'string') {
        refs.push(`event:${updatedState.auth_event_id}`);
      }
      refs.push(`event:${eventId}`);

      return this._buildSessionRotationMatch(
        rule,
        sessionKey,
        Array.from(new Set(refs)),
        windowSeconds
      );
    }

    return null;
  }

  _buildSessionRotationMatch(rule, sessionKey, evidenceRefs, windowSeconds) {
    const ruleId = String(rule.id);
    const conditions = rule.conditions;

    return {
      rule,
      rule_id: ruleId,
      rule_version: String(rule.version),
      classification: String(conditions.classification || rule.category),
      correlation_key_type: 'session_key',
      correlation_key_value: sessionKey,
      count: evidenceRefs.length,
      threshold: 1,
      window_seconds: windowSeconds,
      evidence_refs: evidenceRefs,
      trigger_mode: 'missing_session_rotation',
      reason: `Rule ${ruleId} (v${rule.version}) matched: authenticated session_key used without observed session rotation within ${windowSeconds}s window.`,
    };
  }

  _evaluateDistinctTargetRule(rule, event, nowTs) {
    const conditions = rule.conditions;
    if (!this._matchesEventFilters(conditions, event)) {
      return null;
    }
    const distinctFeature = String(conditions.distinct_feature || '');
    const features = isPlainObject(event.features) ? event.features : {};
    const targetValue = features[distinctFeature];
    if (typeof targetValue !== 'string' || targetValue === '') {
      return null;
    }

    const ruleId = String(rule.id);
    const threshold = conditions.threshold;
    const windowSeconds = conditions.window_seconds;
    const correlationKeys = conditions.correlation_keys;
    const appId = String(event.application_id);
    const eventId = String(event.event_id);

    let bestMatch = null;
    for (const keyType of correlationKeys) {
      const keyValue = event[keyType];
      if (typeof keyValue !== 'string' || keyValue === '') {
        continue;
      }

      const bucketKey = `${appId}|${keyType}:${keyValue}`;
      const entries = this._recordInBucket(
        ruleId,
        bucketKey,
        nowTs,
        eventId,
        windowSeconds,
        targetValue
      );

      const uniqueTargets = new Set();
      for (const entry of entries) {
        if (typeof entry.target === 'string' && entry.target !== '') {
          uniqueTargets.add(entry.target);
        }
      }
      const distinctCount = uniqueTargets.size;

      if (distinctCount >= threshold) {
        if (bestMatch === null || distinctCount > bestMatch.count) {
          const evidenceRefs = this._entriesToEvidenceRefs(entries);
          bestMatch = {
            rule,
            rule_id: ruleId,
            rule_version: String(rule.version),
            classification: String(conditions.classification || rule.category),
            correlation_key_type: keyType,
            correlation_key_value: keyValue,
            count: distinctCount,
            threshold,
            window_seconds: windowSeconds,
            evidence_refs: evidenceRefs,
            trigger_mode: 'distinct_target_threshold',
            reason: `Rule ${ruleId} (v${rule.version}) matched: ${distinctCount} distinct targets accessed for ${keyType} within ${windowSeconds}s window (threshold: ${threshold}).`,
          };
        }
      }
    }

    return bestMatch;
  }

  _recordInBucket(ruleId, bucketKey, nowTs, eventId, windowSeconds, target = null) {
    let ruleBuckets = this._buckets.get(ruleId);
    if (!ruleBuckets) {
      ruleBuckets = new Map();
      this._buckets.set(ruleId, ruleBuckets);
    }

    const cutoff = nowTs - windowSeconds;
    const existing = ruleBuckets.get(bucketKey) || [];

    // Prune expired events and deduplicate by event_id.
    let pruned = [];
    let seenEvent = false;
    for (const entry of existing) {
      if (entry.ts < cutoff) {
        continue;
      }
      if (entry.event_id === eventId) {
        seenEvent = true;
      }
      pruned.push(entry);
    }

    if (!seenEvent) {
      const newEntry = { ts: nowTs, event_id: eventId };
      if (target !== null) {
        newEntry.target = target;
      }
      pruned.push(newEntry);
    }

    // Enforce strict per-bucket event cap (keep most recent entries).
    if (pruned.length > this._maxEventsPerBucket) {
      pruned = pruned.slice(-this._maxEventsPerBucket);
    }

    // Touch LRU position by deleting and reinserting at tail.
    ruleBuckets.delete(bucketKey);
    ruleBuckets.set(bucketKey, pruned);

    // Enforce strict per-rule key cap.
    if (ruleBuckets.size > this._maxKeysPerRule) {
      // First drop fully expired buckets to prefer keeping active keys.
      for (const [candidateKey, candidateEntries] of ruleBuckets.entries()) {
        if (candidateKey === bucketKey) {
          continue;
        }
        const latest =
          candidateEntries.length === 0
            ? -1
            : candidateEntries[candidateEntries.length - 1].ts;
        if (latest < cutoff) {
          ruleBuckets.delete(candidateKey);
        }
        if (ruleBuckets.size <= this._maxKeysPerRule) {
          break;
        }
      }

      // If still over capacity, evict oldest LRU keys from the head.
      while (ruleBuckets.size > this._maxKeysPerRule) {
        const oldestKey = ruleBuckets.keys().next().value;
        if (oldestKey === undefined || oldestKey === bucketKey) {
          break;
        }
        ruleBuckets.delete(oldestKey);
      }
    }

    return pruned;
  }

  _touchSessionState(stateKey, state) {
    this._sessions.delete(stateKey);
    this._sessions.set(stateKey, state);

    while (this._sessions.size > this._maxTrackedSessions) {
      const oldest = this._sessions.keys().next().value;
      if (oldest === undefined || oldest === stateKey) {
        break;
      }
      this._sessions.delete(oldest);
    }
  }

  _removeSessionState(stateKey) {
    this._sessions.delete(stateKey);
  }

  _pruneExpiredSessions(nowTs, windowSeconds) {
    const cutoff = nowTs - Math.max(windowSeconds, 300);
    for (const [key, state] of this._sessions.entries()) {
      if ((state.last_seen_at || 0) < cutoff) {
        this._sessions.delete(key);
      }
    }
  }

  _entriesToEvidenceRefs(entries) {
    const seen = new Set();
    for (const entry of entries) {
      seen.add(`event:${entry.event_id}`);
    }
    return Array.from(seen);
  }
}

module.exports = {
  CorrelationEngine,
};
