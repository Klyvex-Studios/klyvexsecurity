// SPDX-License-Identifier: MPL-2.0
'use strict';

const { ShieldError } = require('./errors');
const { PrivacyRedactor, isPlainObject } = require('./PrivacyRedactor');
const { FeatureExtractor } = require('./FeatureExtractor');
const { EventNormalizer } = require('./EventNormalizer');
const { RuleLoader } = require('./RuleLoader');
const { CorrelationEngine } = require('./CorrelationEngine');
const { RiskScorer } = require('./RiskScorer');
const { IncidentManager } = require('./IncidentManager');
const { InMemoryStorageAdapter } = require('./storage/InMemoryStorageAdapter');

const REQUIRED_STORAGE_METHODS = [
  'saveEvent',
  'getEvents',
  'saveIncident',
  'getIncident',
  'findOpenIncident',
  'getIncidents',
  'clear',
];

function isValidStorageAdapter(candidate) {
  if (candidate === null || typeof candidate !== 'object') {
    return false;
  }
  return REQUIRED_STORAGE_METHODS.every((method) => typeof candidate[method] === 'function');
}

function resolveOption(config, snakeKey, camelKey, fallback) {
  if (Object.prototype.hasOwnProperty.call(config, snakeKey) && config[snakeKey] !== undefined) {
    return config[snakeKey];
  }
  if (Object.prototype.hasOwnProperty.call(config, camelKey) && config[camelKey] !== undefined) {
    return config[camelKey];
  }
  return fallback;
}

/**
 * Primary Node.js Shield Runtime facade implementing Klyvex Shield's local-first
 * event instrumentation, redaction, deterministic correlation, risk scoring,
 * incident management, and local persistence pipeline with exact PHP parity.
 */
class ShieldRuntime {
  constructor(config = {}) {
    if (!isPlainObject(config)) {
      throw new ShieldError('ShieldRuntime configuration must be a plain object.');
    }

    const appId = resolveOption(config, 'application_id', 'applicationId', 'klyvex_node_app');
    if (typeof appId !== 'string' || appId.trim() === '') {
      throw new ShieldError('application_id must be a non-empty string.');
    }
    this._applicationId = appId.trim();

    const hasHmacKey =
      Object.prototype.hasOwnProperty.call(config, 'hmac_key') ||
      Object.prototype.hasOwnProperty.call(config, 'hmacKey');
    let hmacKey;
    if (hasHmacKey) {
      hmacKey = resolveOption(config, 'hmac_key', 'hmacKey', undefined);
      if (typeof hmacKey !== 'string' && !Buffer.isBuffer(hmacKey)) {
        throw new ShieldError('hmac_key must be a string or Buffer.');
      }
    } else {
      hmacKey = PrivacyRedactor.generateEphemeralKey();
    }

    this._redactor = new PrivacyRedactor(hmacKey);
    this._normalizer = new EventNormalizer(this._redactor, new FeatureExtractor());

    const ruleLoader = new RuleLoader();
    let rules;
    if (Object.prototype.hasOwnProperty.call(config, 'rules')) {
      if (!Array.isArray(config.rules)) {
        throw new ShieldError('rules configuration must be a list of rule objects.');
      }
      rules = ruleLoader.loadFromArray(config.rules);
    } else {
      const rulesPath = resolveOption(
        config,
        'rules_path',
        'rulesPath',
        RuleLoader.defaultRulesPath()
      );
      if (typeof rulesPath !== 'string') {
        throw new ShieldError('rules_path must be a string.');
      }
      rules = ruleLoader.loadFile(rulesPath);
    }

    const ruleTuning = resolveOption(config, 'rule_tuning', 'ruleTuning', undefined);
    if (ruleTuning !== undefined) {
      if (!isPlainObject(ruleTuning)) {
        throw new ShieldError('rule_tuning must be an object keyed by rule ID.');
      }
      rules = ruleLoader.applyTuning(rules, ruleTuning);
    }
    this._rules = rules;

    const storage =
      config.storage !== undefined ? config.storage : new InMemoryStorageAdapter();
    if (!isValidStorageAdapter(storage)) {
      throw new ShieldError('storage must implement the Shield StorageAdapter contract.');
    }
    this._storage = storage;

    const maxKeys = resolveOption(config, 'max_keys_per_rule', 'maxKeysPerRule', 1000);
    const maxEventsPerBucket = resolveOption(
      config,
      'max_events_per_bucket',
      'maxEventsPerBucket',
      100
    );
    const maxSessions = resolveOption(
      config,
      'max_tracked_sessions',
      'maxTrackedSessions',
      1000
    );

    this._correlationEngine = new CorrelationEngine(
      this._rules,
      maxKeys,
      maxEventsPerBucket,
      maxSessions
    );
    this._riskScorer = new RiskScorer();
    this._incidentManager = new IncidentManager(this._storage, this._riskScorer);
  }

  record(eventType, payload = {}) {
    const event = this._normalizer.normalize(eventType, payload, this._applicationId);
    this._storage.saveEvent(event);

    const matches = this._correlationEngine.evaluate(event);
    const risk = this._riskScorer.calculate(matches, String(event.occurred_at));
    const incidents = this._incidentManager.processMatches(event, matches);

    return {
      event,
      matches,
      risk,
      incident: incidents[0] || null,
      incidents,
    };
  }

  recordLoginSuccess(payload = {}) {
    return this.record('auth.login_success', payload);
  }

  recordLoginFailure(payload = {}) {
    return this.record('auth.login_failure', payload);
  }

  recordPasswordReset(payload = {}) {
    return this.record('auth.password_reset', payload);
  }

  recordAuthorizationDenied(payload = {}) {
    return this.record('authorization.denied', payload);
  }

  recordRequestObserved(payload = {}) {
    return this.record('request.observed', payload);
  }

  recordResourceAccess(payload = {}) {
    const safe = isPlainObject(payload) ? { ...payload } : {};
    if (safe.status_code === undefined && safe.status_class === undefined) {
      safe.status_code = 200;
    }
    return this.record('request.observed', safe);
  }

  recordStateMutation(payload = {}) {
    const safe = isPlainObject(payload) ? { ...payload } : {};
    if (safe.method === undefined) {
      safe.method = 'POST';
    }
    if (safe.idempotency_key_present === undefined && safe.idempotency_key === undefined) {
      safe.idempotency_key_present = false;
    }
    return this.record('request.observed', safe);
  }

  recordRequestMalformed(payload = {}) {
    return this.record('request.malformed', payload);
  }

  recordSessionCreated(payload = {}) {
    return this.record('session.created', payload);
  }

  recordSessionRotated(payload = {}) {
    return this.record('session.rotated', payload);
  }

  recordSessionInvalidated(payload = {}) {
    return this.record('session.invalidated', payload);
  }

  recordAdminAuthSuccess(payload = {}) {
    return this.record('admin.auth_success', payload);
  }

  recordAdminAuthFailure(payload = {}) {
    return this.record('admin.auth_failure', payload);
  }

  recordAdminAction(payload = {}) {
    return this.record('admin.action', payload);
  }

  getEvents(filters = {}, limit = 100) {
    return this._storage.getEvents(filters, limit);
  }

  getIncidents(filters = {}, limit = 100) {
    return this._storage.getIncidents(filters, limit);
  }

  getIncident(incidentId) {
    return this._storage.getIncident(incidentId);
  }

  updateIncidentStatus(incidentId, status, summary = null, occurredAt = null) {
    return this._incidentManager.updateStatus(incidentId, status, summary, occurredAt);
  }

  getRules() {
    return structuredClone(this._rules);
  }

  getCorrelationStats() {
    return this._correlationEngine.getStats();
  }

  getStorage() {
    return this._storage;
  }
}

module.exports = {
  ShieldRuntime,
};
