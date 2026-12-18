// SPDX-License-Identifier: MPL-2.0
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { InvalidRuleError } = require('./errors');
const { EventNormalizer } = require('./EventNormalizer');
const { isPlainObject } = require('./PrivacyRedactor');

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'schema_version',
  'id',
  'version',
  'name',
  'description',
  'category',
  'scope',
  'languages',
  'frameworks',
  'severity',
  'default_confidence',
  'required_evidence',
  'conditions',
  'exclusions',
  'risk_contribution',
  'remediation',
  'false_positive_notes',
  'references',
  'enabled_by_default',
  'experimental',
]);

const REQUIRED_KEYS = [
  'schema_version',
  'id',
  'version',
  'name',
  'category',
  'scope',
  'severity',
  'default_confidence',
  'required_evidence',
  'conditions',
  'remediation',
];

const ALLOWED_SCOPES = new Set(['codeguard', 'runtime']);
const ALLOWED_SEVERITIES = new Set(['informational', 'low', 'medium', 'high', 'critical']);
const ALLOWED_CONFIDENCES = new Set(['confirmed', 'likely', 'possible', 'requires_review']);
const ALLOWED_CORRELATION_KEYS = new Set([
  'source_key',
  'account_key',
  'session_key',
  'route',
  'application_id',
]);
const ALLOWED_MODES = new Set(['threshold', 'session_anomaly', 'distinct_target_threshold']);
const ALLOWED_EVENT_TYPES = new Set(EventNormalizer.ALLOWED_EVENT_TYPES);

const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+$/;
const RULE_ID_RE = /^KLY-[A-Z0-9]+-[0-9]{3}$/;

/**
 * Loads and fail-closed validates deterministic runtime rules against
 * specification/rule.schema.json and safe runtime execution bounds.
 */
class RuleLoader {
  static MAX_THRESHOLD = 10000;
  static MAX_WINDOW_SECONDS = 86400;

  static defaultRulesPath() {
    return path.join(__dirname, '..', 'rules', 'default_rules.json');
  }

  loadFile(filePath) {
    if (typeof filePath !== 'string' || filePath === '' || filePath.includes('\0')) {
      throw new InvalidRuleError('Rule file path is empty or contains NUL bytes.');
    }

    let stat;
    try {
      stat = fs.lstatSync(filePath);
    } catch (err) {
      throw new InvalidRuleError(`Rule file is missing or unreadable: ${filePath}`, { cause: err });
    }

    if (stat.isSymbolicLink()) {
      throw new InvalidRuleError('Rule file path must not be a symbolic link.');
    }
    if (!stat.isFile()) {
      throw new InvalidRuleError(`Rule file is missing or unreadable: ${filePath}`);
    }

    let contents;
    try {
      contents = fs.readFileSync(filePath, 'utf8');
    } catch (err) {
      throw new InvalidRuleError(`Failed to read rule file: ${filePath}`, { cause: err });
    }

    let decoded;
    try {
      decoded = JSON.parse(contents);
    } catch (err) {
      throw new InvalidRuleError(`Malformed JSON in rule file: ${err.message}`, { cause: err });
    }

    if (Array.isArray(decoded)) {
      return this.loadFromArray(decoded);
    }
    if (isPlainObject(decoded)) {
      if (!Array.isArray(decoded.rules)) {
        throw new InvalidRuleError('Rule file object must contain a "rules" list.');
      }
      return this.loadFromArray(decoded.rules);
    }
    throw new InvalidRuleError(
      'Rule file root must be a JSON array of rule objects or an object with a "rules" array.'
    );
  }

  loadFromArray(rawRules) {
    if (!Array.isArray(rawRules)) {
      throw new InvalidRuleError('Rules collection must be a list of rule objects.');
    }

    const validated = [];
    const seenIds = new Set();

    for (let index = 0; index < rawRules.length; index += 1) {
      const rule = rawRules[index];
      if (!isPlainObject(rule)) {
        throw new InvalidRuleError(`Rule at index ${index} must be an object.`);
      }
      const cleanRule = this._validateRule(structuredClone(rule), index);
      if (seenIds.has(cleanRule.id)) {
        throw new InvalidRuleError(`Duplicate rule id "${cleanRule.id}".`);
      }
      seenIds.add(cleanRule.id);
      validated.push(cleanRule);
    }

    return validated;
  }

  applyTuning(rules, overrides) {
    if (!isPlainObject(overrides)) {
      throw new InvalidRuleError('rule_tuning must be an object keyed by rule ID.');
    }
    const overrideKeys = Object.keys(overrides);
    if (overrideKeys.length === 0) {
      return rules;
    }

    const knownIds = new Set(rules.map((r) => String(r.id)));
    for (const ruleId of overrideKeys) {
      if (!knownIds.has(ruleId)) {
        throw new InvalidRuleError(`Cannot apply tuning to unknown rule id "${ruleId}".`);
      }
    }

    const tuned = [];
    for (let idx = 0; idx < rules.length; idx += 1) {
      let rule = structuredClone(rules[idx]);
      const id = String(rule.id);
      if (Object.prototype.hasOwnProperty.call(overrides, id)) {
        const override = overrides[id];
        if (!isPlainObject(override)) {
          throw new InvalidRuleError(`Tuning override for "${id}" must be an object.`);
        }
        for (const [k, v] of Object.entries(override)) {
          if (k === 'threshold' || k === 'window_seconds' || k === 'rotation_grace_seconds') {
            rule.conditions[k] = v;
          } else if (k === 'enabled_by_default') {
            rule.enabled_by_default = v;
          } else if (k === 'risk_contribution') {
            rule.risk_contribution = v;
          } else {
            throw new InvalidRuleError(`Unsupported tuning key "${k}" for rule "${id}".`);
          }
        }
        rule = this._validateRule(rule, idx);
      }
      tuned.push(rule);
    }

    return tuned;
  }

  _validateRule(rule, index) {
    for (const key of Object.keys(rule)) {
      if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
        throw new InvalidRuleError(
          `Rule at index ${index} contains disallowed property "${key}".`
        );
      }
    }

    for (const req of REQUIRED_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(rule, req)) {
        throw new InvalidRuleError(
          `Rule at index ${index} is missing required property "${req}".`
        );
      }
    }

    if (typeof rule.schema_version !== 'string' || !SEMVER_RE.test(rule.schema_version)) {
      throw new InvalidRuleError(`Rule at index ${index} has invalid schema_version.`);
    }

    if (typeof rule.id !== 'string' || !RULE_ID_RE.test(rule.id)) {
      throw new InvalidRuleError(`Rule at index ${index} has invalid id format.`);
    }

    const id = rule.id;

    for (const strField of ['version', 'name', 'category', 'remediation']) {
      if (typeof rule[strField] !== 'string' || rule[strField].trim() === '') {
        throw new InvalidRuleError(
          `Rule "${id}" property "${strField}" must be a non-empty string.`
        );
      }
    }

    if (
      Object.prototype.hasOwnProperty.call(rule, 'description') &&
      typeof rule.description !== 'string'
    ) {
      throw new InvalidRuleError(`Rule "${id}" description must be a string.`);
    }

    this._assertUniqueStringList(rule.scope, 'scope', id, 1, ALLOWED_SCOPES);
    if (!rule.scope.includes('runtime')) {
      throw new InvalidRuleError(`Rule "${id}" must include "runtime" in scope.`);
    }

    if (typeof rule.severity !== 'string' || !ALLOWED_SEVERITIES.has(rule.severity)) {
      throw new InvalidRuleError(`Rule "${id}" has invalid severity.`);
    }

    if (
      typeof rule.default_confidence !== 'string' ||
      !ALLOWED_CONFIDENCES.has(rule.default_confidence)
    ) {
      throw new InvalidRuleError(`Rule "${id}" has invalid default_confidence.`);
    }

    this._assertUniqueStringList(rule.required_evidence, 'required_evidence', id, 0, null);

    for (const optUniqueList of ['languages', 'frameworks']) {
      if (Object.prototype.hasOwnProperty.call(rule, optUniqueList)) {
        this._assertUniqueStringList(rule[optUniqueList], optUniqueList, id, 0, null);
      }
    }

    for (const optList of ['false_positive_notes', 'references']) {
      if (Object.prototype.hasOwnProperty.call(rule, optList)) {
        if (!Array.isArray(rule[optList])) {
          throw new InvalidRuleError(
            `Rule "${id}" property "${optList}" must be an array of strings.`
          );
        }
        for (const item of rule[optList]) {
          if (typeof item !== 'string') {
            throw new InvalidRuleError(
              `Rule "${id}" property "${optList}" must contain only strings.`
            );
          }
        }
      }
    }

    if (Object.prototype.hasOwnProperty.call(rule, 'exclusions')) {
      if (!Array.isArray(rule.exclusions)) {
        throw new InvalidRuleError(`Rule "${id}" exclusions must be an array of objects.`);
      }
      for (const excl of rule.exclusions) {
        if (!isPlainObject(excl)) {
          throw new InvalidRuleError(`Rule "${id}" exclusions items must be objects.`);
        }
      }
    }

    if (
      Object.prototype.hasOwnProperty.call(rule, 'risk_contribution') &&
      rule.risk_contribution !== null
    ) {
      if (
        typeof rule.risk_contribution !== 'number' ||
        !Number.isFinite(rule.risk_contribution) ||
        rule.risk_contribution < 0
      ) {
        throw new InvalidRuleError(
          `Rule "${id}" risk_contribution must be a non-negative number or null.`
        );
      }
    }

    for (const boolKey of ['enabled_by_default', 'experimental']) {
      if (
        Object.prototype.hasOwnProperty.call(rule, boolKey) &&
        typeof rule[boolKey] !== 'boolean'
      ) {
        throw new InvalidRuleError(`Rule "${id}" property "${boolKey}" must be a boolean.`);
      }
    }

    this._validateConditions(rule.conditions, id);

    return rule;
  }

  _validateConditions(conditions, ruleId) {
    if (!isPlainObject(conditions) || Object.keys(conditions).length === 0) {
      throw new InvalidRuleError(`Rule "${ruleId}" conditions must be a non-empty object.`);
    }

    if (!Array.isArray(conditions.event_types) || conditions.event_types.length === 0) {
      throw new InvalidRuleError(
        `Rule "${ruleId}" conditions.event_types must be a non-empty list.`
      );
    }
    for (const et of conditions.event_types) {
      if (typeof et !== 'string' || !ALLOWED_EVENT_TYPES.has(et)) {
        throw new InvalidRuleError(`Rule "${ruleId}" references invalid event_type "${String(et)}".`);
      }
    }

    if (!Array.isArray(conditions.correlation_keys) || conditions.correlation_keys.length === 0) {
      throw new InvalidRuleError(
        `Rule "${ruleId}" conditions.correlation_keys must be a non-empty list.`
      );
    }
    for (const ck of conditions.correlation_keys) {
      if (typeof ck !== 'string' || !ALLOWED_CORRELATION_KEYS.has(ck)) {
        throw new InvalidRuleError(
          `Rule "${ruleId}" references unsupported correlation key "${String(ck)}".`
        );
      }
    }

    const mode = conditions.mode === undefined ? 'threshold' : conditions.mode;
    if (typeof mode !== 'string' || !ALLOWED_MODES.has(mode)) {
      throw new InvalidRuleError(
        `Rule "${ruleId}" has unsupported conditions.mode "${String(mode)}".`
      );
    }

    if (
      typeof conditions.threshold !== 'number' ||
      !Number.isInteger(conditions.threshold) ||
      conditions.threshold < 1 ||
      conditions.threshold > RuleLoader.MAX_THRESHOLD
    ) {
      throw new InvalidRuleError(
        `Rule "${ruleId}" conditions.threshold must be an integer between 1 and ${RuleLoader.MAX_THRESHOLD}.`
      );
    }

    if (
      typeof conditions.window_seconds !== 'number' ||
      !Number.isInteger(conditions.window_seconds) ||
      conditions.window_seconds < 1 ||
      conditions.window_seconds > RuleLoader.MAX_WINDOW_SECONDS
    ) {
      throw new InvalidRuleError(
        `Rule "${ruleId}" conditions.window_seconds must be an integer between 1 and ${RuleLoader.MAX_WINDOW_SECONDS}.`
      );
    }

    if (conditions.rotation_grace_seconds !== undefined) {
      if (
        typeof conditions.rotation_grace_seconds !== 'number' ||
        !Number.isInteger(conditions.rotation_grace_seconds) ||
        conditions.rotation_grace_seconds < 0 ||
        conditions.rotation_grace_seconds > RuleLoader.MAX_WINDOW_SECONDS
      ) {
        throw new InvalidRuleError(
          `Rule "${ruleId}" conditions.rotation_grace_seconds must be an integer between 0 and ${RuleLoader.MAX_WINDOW_SECONDS}.`
        );
      }
    }

    if (
      conditions.classification !== undefined &&
      (typeof conditions.classification !== 'string' || conditions.classification.trim() === '')
    ) {
      throw new InvalidRuleError(
        `Rule "${ruleId}" conditions.classification must be a non-empty string.`
      );
    }

    if (mode === 'distinct_target_threshold') {
      if (typeof conditions.distinct_feature !== 'string' || conditions.distinct_feature.trim() === '') {
        throw new InvalidRuleError(
          `Rule "${ruleId}" distinct_target_threshold requires a non-empty conditions.distinct_feature.`
        );
      }
    } else if (
      conditions.distinct_feature !== undefined &&
      (typeof conditions.distinct_feature !== 'string' || conditions.distinct_feature.trim() === '')
    ) {
      throw new InvalidRuleError(
        `Rule "${ruleId}" conditions.distinct_feature must be a non-empty string.`
      );
    }

    if (
      conditions.required_status_class !== undefined &&
      (typeof conditions.required_status_class !== 'string' || !/^[1-5]xx$/.test(conditions.required_status_class))
    ) {
      throw new InvalidRuleError(
        `Rule "${ruleId}" conditions.required_status_class must match ^[1-5]xx$.`
      );
    }

    if (
      conditions.require_feature_false !== undefined &&
      (typeof conditions.require_feature_false !== 'string' || conditions.require_feature_false.trim() === '')
    ) {
      throw new InvalidRuleError(
        `Rule "${ruleId}" conditions.require_feature_false must be a non-empty string.`
      );
    }

    for (const listOpt of ['required_methods', 'route_prefixes']) {
      if (conditions[listOpt] !== undefined) {
        this._assertUniqueStringList(conditions[listOpt], `conditions.${listOpt}`, ruleId, 1, null);
      }
    }
  }

  _assertUniqueStringList(value, field, ruleId, minItems, allowedValues) {
    if (!Array.isArray(value)) {
      throw new InvalidRuleError(`Rule "${ruleId}" property "${field}" must be a list.`);
    }
    if (value.length < minItems) {
      throw new InvalidRuleError(
        `Rule "${ruleId}" property "${field}" must contain at least ${minItems} item(s).`
      );
    }
    const seen = new Set();
    for (const item of value) {
      if (typeof item !== 'string' || item === '') {
        throw new InvalidRuleError(
          `Rule "${ruleId}" property "${field}" must contain non-empty strings.`
        );
      }
      if (allowedValues !== null && !allowedValues.has(item)) {
        throw new InvalidRuleError(
          `Rule "${ruleId}" property "${field}" contains invalid value "${item}".`
        );
      }
      if (seen.has(item)) {
        throw new InvalidRuleError(
          `Rule "${ruleId}" property "${field}" must contain unique items.`
        );
      }
      seen.add(item);
    }
  }
}

module.exports = {
  RuleLoader,
};
