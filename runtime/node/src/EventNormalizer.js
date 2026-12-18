// SPDX-License-Identifier: MPL-2.0
'use strict';

const crypto = require('node:crypto');
const { InvalidEventError } = require('./errors');
const { FeatureExtractor } = require('./FeatureExtractor');
const { isPlainObject } = require('./PrivacyRedactor');

const ALLOWED_EVENT_TYPES = Object.freeze([
  'auth.login_success',
  'auth.login_failure',
  'auth.password_reset',
  'authorization.denied',
  'request.observed',
  'request.malformed',
  'session.created',
  'session.rotated',
  'session.invalidated',
  'admin.auth_success',
  'admin.auth_failure',
  'admin.action',
]);

const ALLOWED_EVENT_TYPE_SET = new Set(ALLOWED_EVENT_TYPES);

const ALLOWED_OUTCOMES = Object.freeze(['success', 'failure', 'denied', 'unknown']);
const ALLOWED_OUTCOME_SET = new Set(ALLOWED_OUTCOMES);

const DEFAULT_OUTCOMES = Object.freeze({
  'auth.login_success': 'success',
  'auth.login_failure': 'failure',
  'auth.password_reset': 'unknown',
  'authorization.denied': 'denied',
  'request.observed': 'unknown',
  'request.malformed': 'failure',
  'session.created': 'success',
  'session.rotated': 'success',
  'session.invalidated': 'success',
  'admin.auth_success': 'success',
  'admin.auth_failure': 'failure',
  'admin.action': 'unknown',
});

const KNOWN_PAYLOAD_KEYS = new Set([
  'event_id',
  'occurred_at',
  'source_key',
  'source',
  'ip',
  'client_ip',
  'account_key',
  'account',
  'user_id',
  'username',
  'email',
  'session_key',
  'session',
  'session_id',
  'session_token',
  'route',
  'method',
  'status_class',
  'status_code',
  'outcome',
  'resource_id',
  'owner_id',
  'target_id',
  'idempotency_key',
  'idempotency_key_present',
  'features',
  'metadata',
]);

const EVENT_ID_RE = /^[A-Za-z0-9._:-]+$/;
const RFC3339_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|([+-])(\d{2}):(\d{2}))$/;
const HTTP_METHOD_RE = /^[A-Z]{2,16}$/;
const STATUS_CLASS_RE = /^[1-5]xx$/;

function pad2(n) {
  return String(n).padStart(2, '0');
}

function parseStrictRfc3339(trimmed) {
  const match = RFC3339_RE.exec(trimmed);
  if (!match) {
    throw new InvalidEventError('occurred_at must be a valid RFC3339 date-time string.');
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);

  if (month < 1 || month > 12 || day < 1 || day > 31) {
    throw new InvalidEventError('Unable to parse occurred_at timestamp.');
  }
  if (hour > 23 || minute > 59 || second > 59) {
    throw new InvalidEventError('Unable to parse occurred_at timestamp.');
  }
  if (match[8]) {
    const tzH = Number(match[9]);
    const tzM = Number(match[10]);
    if (tzH > 23 || tzM > 59) {
      throw new InvalidEventError('Unable to parse occurred_at timestamp.');
    }
  }
  // Verify exact calendar date (reject e.g. Feb 30).
  const checkDate = new Date(Date.UTC(year, month - 1, day));
  if (
    checkDate.getUTCFullYear() !== year ||
    checkDate.getUTCMonth() !== month - 1 ||
    checkDate.getUTCDate() !== day
  ) {
    throw new InvalidEventError('Unable to parse occurred_at timestamp.');
  }

  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    throw new InvalidEventError('Unable to parse occurred_at timestamp.');
  }
  return parsed;
}

/**
 * Normalizes application-level signals into strict Klyvex Runtime Events
 * conforming to specification/event.schema.json.
 */
class EventNormalizer {
  static SCHEMA_VERSION = '0.1.0';
  static EVENT_VERSION = '1';
  static ALLOWED_EVENT_TYPES = ALLOWED_EVENT_TYPES;
  static ALLOWED_OUTCOMES = ALLOWED_OUTCOMES;

  constructor(redactor, featureExtractor = null) {
    this._redactor = redactor;
    this._featureExtractor = featureExtractor || new FeatureExtractor();
  }

  normalize(eventType, payload, applicationId) {
    if (typeof eventType !== 'string' || !ALLOWED_EVENT_TYPE_SET.has(eventType)) {
      throw new InvalidEventError(`Unsupported event_type "${String(eventType)}".`);
    }
    if (payload !== undefined && !isPlainObject(payload)) {
      throw new InvalidEventError('Event payload must be a plain object.');
    }
    const safePayload = payload || {};

    if (typeof applicationId !== 'string' || applicationId.trim() === '') {
      throw new InvalidEventError('application_id must be a non-empty string.');
    }
    const appId = applicationId.trim();

    const eventId = this._resolveEventId(safePayload.event_id);
    const occurredAt = this._resolveTimestamp(safePayload.occurred_at);

    // Extract and pseudonymize identity/correlation keys; raw inputs are never retained.
    const rawSource = this._extractOptionalString(safePayload, [
      'source_key',
      'source',
      'ip',
      'client_ip',
    ]);
    const rawAccount = this._extractOptionalString(safePayload, [
      'account_key',
      'account',
      'user_id',
      'username',
      'email',
    ]);
    const rawSession = this._extractOptionalString(safePayload, [
      'session_key',
      'session',
      'session_id',
      'session_token',
    ]);

    const sourceKey = this._redactor.pseudonymizeSource(rawSource);
    const accountKey = this._redactor.pseudonymizeAccount(rawAccount);
    const sessionKey = this._redactor.pseudonymizeSession(rawSession);

    const rawRoute =
      safePayload.route !== undefined
        ? this._requireOptionalString(safePayload.route, 'route')
        : null;
    const route = this._redactor.normalizeRoute(rawRoute);

    const method = this._resolveMethod(safePayload.method);
    const statusClass = this._resolveStatusClass(safePayload.status_class, safePayload.status_code);
    const outcome = this._resolveOutcome(safePayload.outcome, eventType);

    const rawFeaturesInput = safePayload.features === undefined ? {} : safePayload.features;
    if (!isPlainObject(rawFeaturesInput)) {
      throw new InvalidEventError('features must be a plain object.');
    }
    const rawFeatures = { ...rawFeaturesInput };

    let rawResource = this._extractOptionalString(safePayload, [
      'resource_id',
      'owner_id',
      'target_id',
    ]);
    if (rawResource === null) {
      rawResource = this._extractOptionalString(rawFeatures, [
        'resource_id',
        'owner_id',
        'target_id',
      ]);
    }
    const resourceKey = this._redactor.pseudonymizeResource(rawResource);

    let idempotencyPresent = null;
    if (typeof safePayload.idempotency_key_present === 'boolean') {
      idempotencyPresent = safePayload.idempotency_key_present;
    } else if (typeof safePayload.idempotency_key === 'string') {
      idempotencyPresent = safePayload.idempotency_key.trim() !== '';
    } else if (typeof rawFeatures.idempotency_key === 'string') {
      idempotencyPresent = rawFeatures.idempotency_key.trim() !== '';
    }

    delete rawFeatures.resource_id;
    delete rawFeatures.owner_id;
    delete rawFeatures.target_id;
    delete rawFeatures.idempotency_key;

    const sanitizedFeaturesResult = this._redactor.sanitizeFeatures(rawFeatures);
    if (resourceKey !== null && sanitizedFeaturesResult.features.resource_key === undefined) {
      sanitizedFeaturesResult.features.resource_key = resourceKey;
    }
    if (
      idempotencyPresent !== null &&
      sanitizedFeaturesResult.features.idempotency_key_present === undefined
    ) {
      sanitizedFeaturesResult.features.idempotency_key_present = idempotencyPresent;
    }

    const rawMetadata = safePayload.metadata === undefined ? {} : safePayload.metadata;
    if (!isPlainObject(rawMetadata)) {
      throw new InvalidEventError('metadata must be a plain object.');
    }
    const sanitizedMetadataResult = this._redactor.sanitizeMetadata(rawMetadata);

    let totalStripped =
      sanitizedFeaturesResult.stripped_count + sanitizedMetadataResult.stripped_count;

    // Count any explicitly prohibited top-level keys passed into payload (never stored).
    for (const topKey of Object.keys(safePayload)) {
      if (KNOWN_PAYLOAD_KEYS.has(topKey)) {
        continue;
      }
      if (this._redactor.isProhibitedKey(topKey)) {
        totalStripped += 1;
      }
    }

    const event = {
      schema_version: EventNormalizer.SCHEMA_VERSION,
      event_id: eventId,
      event_version: EventNormalizer.EVENT_VERSION,
      event_type: eventType,
      occurred_at: occurredAt,
      application_id: appId,
      source_key: sourceKey,
      account_key: accountKey,
      session_key: sessionKey,
      route,
      method,
      status_class: statusClass,
      outcome,
      features: {},
    };

    event.features = this._featureExtractor.extract(
      event,
      sanitizedFeaturesResult.features,
      totalStripped
    );

    if (Object.keys(sanitizedMetadataResult.metadata).length > 0) {
      event.metadata = sanitizedMetadataResult.metadata;
    }

    return event;
  }

  static formatUtcTimestamp(date) {
    const dt = date instanceof Date ? date : new Date(date);
    if (Number.isNaN(dt.getTime())) {
      throw new InvalidEventError('Invalid Date for UTC timestamp formatting.');
    }
    return (
      `${dt.getUTCFullYear()}-${pad2(dt.getUTCMonth() + 1)}-${pad2(dt.getUTCDate())}` +
      `T${pad2(dt.getUTCHours())}:${pad2(dt.getUTCMinutes())}:${pad2(dt.getUTCSeconds())}Z`
    );
  }

  static parseTimestampToUnix(rfc3339) {
    if (typeof rfc3339 !== 'string') {
      throw new InvalidEventError('Invalid RFC3339 timestamp.');
    }
    const dt = parseStrictRfc3339(rfc3339.trim());
    return Math.floor(dt.getTime() / 1000);
  }

  _resolveEventId(raw) {
    if (raw === null || raw === undefined) {
      return 'evt_' + crypto.randomBytes(12).toString('hex');
    }
    if (typeof raw !== 'string') {
      throw new InvalidEventError('event_id must be a non-empty string.');
    }
    const clean = raw.trim();
    if (clean === '' || clean.length > 128 || !EVENT_ID_RE.test(clean)) {
      throw new InvalidEventError('event_id contains invalid characters or length.');
    }
    return clean;
  }

  _resolveTimestamp(raw) {
    if (raw === null || raw === undefined) {
      return EventNormalizer.formatUtcTimestamp(new Date());
    }
    if (raw instanceof Date) {
      if (Number.isNaN(raw.getTime())) {
        throw new InvalidEventError('occurred_at Date instance is invalid.');
      }
      return EventNormalizer.formatUtcTimestamp(raw);
    }
    if (typeof raw === 'number' && Number.isInteger(raw)) {
      if (raw < 0) {
        throw new InvalidEventError('occurred_at Unix timestamp must be non-negative.');
      }
      return EventNormalizer.formatUtcTimestamp(new Date(raw * 1000));
    }
    if (typeof raw === 'string') {
      const trimmed = raw.trim();
      if (trimmed === '') {
        throw new InvalidEventError('occurred_at must not be an empty string.');
      }
      const dt = parseStrictRfc3339(trimmed);
      return EventNormalizer.formatUtcTimestamp(dt);
    }
    throw new InvalidEventError(
      'occurred_at must be an RFC3339 string, Date, integer timestamp, or null.'
    );
  }

  _extractOptionalString(payload, keys) {
    for (const key of keys) {
      if (Object.prototype.hasOwnProperty.call(payload, key) && payload[key] !== null && payload[key] !== undefined) {
        const val = payload[key];
        if (typeof val !== 'string' && !(typeof val === 'number' && Number.isInteger(val))) {
          throw new InvalidEventError(`Field "${key}" must be a string or null.`);
        }
        return String(val);
      }
    }
    return null;
  }

  _requireOptionalString(value, field) {
    if (value === null || value === undefined) {
      return null;
    }
    if (typeof value !== 'string') {
      throw new InvalidEventError(`Field "${field}" must be a string or null.`);
    }
    return value;
  }

  _resolveMethod(raw) {
    if (raw === null || raw === undefined) {
      return null;
    }
    if (typeof raw !== 'string') {
      throw new InvalidEventError('method must be a string or null.');
    }
    const clean = raw.trim().toUpperCase();
    if (clean === '') {
      return null;
    }
    if (!HTTP_METHOD_RE.test(clean)) {
      throw new InvalidEventError('method must be a valid HTTP verb.');
    }
    return clean;
  }

  _resolveStatusClass(rawStatusClass, rawStatusCode) {
    if (rawStatusClass !== null && rawStatusClass !== undefined) {
      if (typeof rawStatusClass === 'number' && Number.isInteger(rawStatusClass)) {
        return this._statusCodeToClass(rawStatusClass);
      }
      if (typeof rawStatusClass !== 'string') {
        throw new InvalidEventError('status_class must match ^[1-5]xx$ or be null.');
      }
      const clean = rawStatusClass.trim().toLowerCase();
      if (clean === '') {
        return null;
      }
      if (!STATUS_CLASS_RE.test(clean)) {
        throw new InvalidEventError(
          `Invalid status_class "${rawStatusClass}"; expected ^[1-5]xx$.`
        );
      }
      return clean;
    }

    if (rawStatusCode !== null && rawStatusCode !== undefined) {
      if (typeof rawStatusCode !== 'number' || !Number.isInteger(rawStatusCode)) {
        throw new InvalidEventError('status_code must be an integer between 100 and 599.');
      }
      return this._statusCodeToClass(rawStatusCode);
    }

    return null;
  }

  _statusCodeToClass(code) {
    if (code < 100 || code > 599) {
      throw new InvalidEventError(
        `HTTP status_code ${code} is out of valid range 100..599.`
      );
    }
    return `${Math.trunc(code / 100)}xx`;
  }

  _resolveOutcome(rawOutcome, eventType) {
    if (rawOutcome === null || rawOutcome === undefined) {
      return DEFAULT_OUTCOMES[eventType] || 'unknown';
    }
    if (typeof rawOutcome !== 'string') {
      throw new InvalidEventError('outcome must be a valid outcome enum string or null.');
    }
    const clean = rawOutcome.trim().toLowerCase();
    if (!ALLOWED_OUTCOME_SET.has(clean)) {
      throw new InvalidEventError(`Invalid outcome "${rawOutcome}".`);
    }
    return clean;
  }
}

module.exports = {
  EventNormalizer,
};
