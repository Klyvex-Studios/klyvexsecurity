// SPDX-License-Identifier: MPL-2.0
'use strict';

const crypto = require('node:crypto');
const { ShieldError } = require('./errors');

const SAFE_INDICATOR_KEYS = new Set([
  'credential_material_present',
  'session_rotated',
  'mfa_verified',
  'token_expired',
  'password_reset_requested',
  'has_source_key',
  'has_account_key',
  'has_session_key',
  'correlation_key_type',
  'correlation_key_value',
  'resource_key',
  'idempotency_key_present',
]);

const PROHIBITED_EXACT_KEYS = new Set([
  'pwd',
  'token',
  'credential',
  'credentials',
  'body',
  'payload',
  'headers',
  'header',
  'email',
  'username',
  'user',
  'ip',
  'pem',
  'key',
  'auth',
  '__proto__',
  'constructor',
  'prototype',
]);

const PROHIBITED_KEY_SUBSTRINGS = [
  'password',
  'passwd',
  'passphrase',
  'secret',
  'api_key',
  'apikey',
  'access_key',
  'private_key',
  'privkey',
  'authorization',
  'auth_header',
  'bearer',
  'cookie',
  'phpsessid',
  'session_id',
  'sessionid',
  'session_token',
  'raw_session',
  'access_token',
  'refresh_token',
  'id_token',
  'csrf_token',
  'jwt',
  'request_body',
  'raw_body',
  'payload_body',
  'raw_headers',
  'raw_ip',
  'client_ip',
  'ip_address',
  'user_email',
  'credit_card',
  'card_number',
  'cvv',
  'ssn',
];

const PEM_RE = /-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----/i;
const AUTH_SCHEME_RE = /^(?:Bearer|Basic|Digest)\s+\S+/i;
const KNOWN_TOKEN_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk_(?:live|test)_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/;
const JWT_RE = /^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$/;
const INLINE_KV_SECRET_RE =
  /(?:^|[\s;&])(?:password|passwd|secret|api_key|token|phpsessid|authorization|cookie)\s*[:=]\s*\S+/i;
const CONTROL_CHARS_RE = /[\x00-\x1F\x7F]+/g;

function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Privacy minimization, redaction, and keyed HMAC-SHA256 pseudonymization
 * aligned with docs/TELEMETRY_SPEC.md, docs/PRIVACY_MODEL.md, and
 * runtime/php/src/PrivacyRedactor.php.
 */
class PrivacyRedactor {
  static MIN_HMAC_KEY_BYTES = 16;
  static MAX_STRING_LENGTH = 256;
  static MAX_FEATURES_COUNT = 64;
  static MAX_METADATA_KEYS = 64;
  static MAX_METADATA_DEPTH = 3;

  constructor(hmacKey) {
    let keyBuf;
    if (typeof hmacKey === 'string') {
      keyBuf = Buffer.from(hmacKey, 'utf8');
    } else if (Buffer.isBuffer(hmacKey)) {
      keyBuf = Buffer.from(hmacKey);
    } else {
      throw new ShieldError('HMAC pseudonymization key must be a string or Buffer.');
    }

    if (keyBuf.length < PrivacyRedactor.MIN_HMAC_KEY_BYTES) {
      throw new ShieldError(
        `HMAC pseudonymization key must be at least ${PrivacyRedactor.MIN_HMAC_KEY_BYTES} bytes.`
      );
    }
    this._hmacKey = keyBuf;
  }

  static generateEphemeralKey() {
    return crypto.randomBytes(32);
  }

  pseudonymizeSource(rawSource) {
    return this._pseudonymize('source', 'src_', rawSource);
  }

  pseudonymizeAccount(rawAccount) {
    return this._pseudonymize('account', 'acct_', rawAccount);
  }

  pseudonymizeSession(rawSession) {
    return this._pseudonymize('session', 'sess_', rawSession);
  }

  pseudonymizeResource(rawResource) {
    return this._pseudonymize('resource', 'res_', rawResource);
  }

  _pseudonymize(domain, prefix, raw) {
    if (raw === null || raw === undefined) {
      return null;
    }
    const normalized = String(raw).trim();
    if (normalized === '') {
      return null;
    }
    const digest = crypto
      .createHmac('sha256', this._hmacKey)
      .update(`${domain}:${normalized}`, 'utf8')
      .digest('hex');
    return prefix + digest.slice(0, 24);
  }

  isProhibitedKey(key) {
    if (typeof key !== 'string') {
      return true;
    }
    const normalized = key.trim().toLowerCase().replace(/[\-.\s]+/g, '_');
    if (normalized === '') {
      return true;
    }
    if (SAFE_INDICATOR_KEYS.has(normalized)) {
      return false;
    }
    if (PROHIBITED_EXACT_KEYS.has(normalized)) {
      return true;
    }
    for (const needle of PROHIBITED_KEY_SUBSTRINGS) {
      if (normalized.includes(needle)) {
        return true;
      }
    }
    return false;
  }

  looksLikeSecretValue(value) {
    if (typeof value !== 'string') {
      return false;
    }
    const trimmed = value.trim();
    if (trimmed === '') {
      return false;
    }
    if (PEM_RE.test(trimmed)) {
      return true;
    }
    if (AUTH_SCHEME_RE.test(trimmed)) {
      return true;
    }
    if (KNOWN_TOKEN_RE.test(trimmed)) {
      return true;
    }
    if (JWT_RE.test(trimmed)) {
      return true;
    }
    if (INLINE_KV_SECRET_RE.test(trimmed)) {
      return true;
    }
    return false;
  }

  normalizeRoute(route) {
    if (route === null || route === undefined) {
      return null;
    }
    let clean = String(route).trim();
    if (clean === '') {
      return null;
    }
    // Strip query strings and URL fragments to prevent token/credential leakage.
    clean = clean.replace(/[?#].*$/, '');
    // Strip ASCII control characters.
    clean = clean.replace(CONTROL_CHARS_RE, '');
    // Collapse repeated slashes.
    clean = clean.replace(/\/+/g, '/');
    clean = clean.trim();
    if (clean === '') {
      return null;
    }
    if (clean.length > PrivacyRedactor.MAX_STRING_LENGTH) {
      clean = clean.slice(0, PrivacyRedactor.MAX_STRING_LENGTH);
    }
    return clean;
  }

  sanitizeFeatures(rawFeatures) {
    const sanitized = {};
    let stripped = 0;
    let count = 0;

    for (const [key, value] of Object.entries(rawFeatures)) {
      const cleanKey = key.trim();
      if (cleanKey === '' || this.isProhibitedKey(cleanKey)) {
        stripped += 1;
        continue;
      }
      if (count >= PrivacyRedactor.MAX_FEATURES_COUNT) {
        stripped += 1;
        continue;
      }

      if (value === null || typeof value === 'boolean') {
        sanitized[cleanKey] = value;
        count += 1;
        continue;
      }
      if (typeof value === 'number') {
        if (!Number.isFinite(value)) {
          stripped += 1;
          continue;
        }
        sanitized[cleanKey] = value;
        count += 1;
        continue;
      }
      if (typeof value === 'string') {
        if (
          Buffer.byteLength(value, 'utf8') > PrivacyRedactor.MAX_STRING_LENGTH ||
          this.looksLikeSecretValue(value)
        ) {
          stripped += 1;
          continue;
        }
        sanitized[cleanKey] = value.replace(CONTROL_CHARS_RE, ' ').trim();
        count += 1;
        continue;
      }

      // Nested arrays, objects, symbols, undefined, or functions are not permitted in features.
      stripped += 1;
    }

    return {
      features: sanitized,
      stripped_count: stripped,
    };
  }

  sanitizeMetadata(rawMetadata, depth = 0) {
    const entries = Object.entries(rawMetadata);
    if (depth >= PrivacyRedactor.MAX_METADATA_DEPTH) {
      return { metadata: {}, stripped_count: entries.length };
    }

    const sanitized = {};
    let stripped = 0;
    let count = 0;

    for (const [key, value] of entries) {
      const cleanKey = key.trim();
      if (cleanKey === '' || this.isProhibitedKey(cleanKey)) {
        stripped += 1;
        continue;
      }
      if (count >= PrivacyRedactor.MAX_METADATA_KEYS) {
        stripped += 1;
        continue;
      }

      if (value === null || typeof value === 'boolean') {
        sanitized[cleanKey] = value;
        count += 1;
        continue;
      }
      if (typeof value === 'number') {
        if (!Number.isFinite(value)) {
          stripped += 1;
          continue;
        }
        sanitized[cleanKey] = value;
        count += 1;
        continue;
      }
      if (typeof value === 'string') {
        if (
          Buffer.byteLength(value, 'utf8') > PrivacyRedactor.MAX_STRING_LENGTH ||
          this.looksLikeSecretValue(value)
        ) {
          stripped += 1;
          continue;
        }
        sanitized[cleanKey] = value.replace(CONTROL_CHARS_RE, ' ').trim();
        count += 1;
        continue;
      }
      if (Array.isArray(value)) {
        const cleanList = [];
        for (const item of value) {
          if (cleanList.length >= PrivacyRedactor.MAX_METADATA_KEYS) {
            stripped += 1;
            break;
          }
          if (item === null || typeof item === 'boolean') {
            cleanList.push(item);
          } else if (typeof item === 'number' && Number.isFinite(item)) {
            cleanList.push(item);
          } else if (
            typeof item === 'string' &&
            Buffer.byteLength(item, 'utf8') <= PrivacyRedactor.MAX_STRING_LENGTH &&
            !this.looksLikeSecretValue(item)
          ) {
            cleanList.push(item.replace(CONTROL_CHARS_RE, ' ').trim());
          } else {
            stripped += 1;
          }
        }
        sanitized[cleanKey] = cleanList;
        count += 1;
        continue;
      }
      if (isPlainObject(value)) {
        const nested = this.sanitizeMetadata(value, depth + 1);
        stripped += nested.stripped_count;
        if (Object.keys(nested.metadata).length > 0) {
          sanitized[cleanKey] = nested.metadata;
          count += 1;
        }
        continue;
      }

      stripped += 1;
    }

    return {
      metadata: sanitized,
      stripped_count: stripped,
    };
  }
}

module.exports = {
  PrivacyRedactor,
  isPlainObject,
};
