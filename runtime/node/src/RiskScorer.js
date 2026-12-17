// SPDX-License-Identifier: MPL-2.0
'use strict';

const { EventNormalizer } = require('./EventNormalizer');
const { isPlainObject } = require('./PrivacyRedactor');

const SEVERITY_DEFAULT_WEIGHTS = Object.freeze({
  informational: 0,
  low: 10,
  medium: 20,
  high: 35,
  critical: 60,
});

/**
 * Deterministic risk calculator producing risk summaries strictly conforming
 * to specification/risk.schema.json without double-counting duplicate rules or evidence.
 */
class RiskScorer {
  static SCHEMA_VERSION = '0.1.0';
  static MODEL_VERSION = '0.1.0';
  static MAX_EVIDENCE_REFS_PER_CONTRIBUTION = 100;

  calculate(matches, calculatedAt = null, existingRisk = null) {
    const timestamp = calculatedAt || EventNormalizer.formatUtcTimestamp(new Date());

    const byRule = new Map();

    if (
      isPlainObject(existingRisk) &&
      Array.isArray(existingRisk.contributions)
    ) {
      for (const contrib of existingRisk.contributions) {
        if (!isPlainObject(contrib) || typeof contrib.rule_id !== 'string' || contrib.rule_id === '') {
          continue;
        }
        const ruleId = contrib.rule_id;
        byRule.set(ruleId, {
          rule_id: ruleId,
          rule_version: String(contrib.rule_version || '0.1.0'),
          value: this._normalizeValue(contrib.value ?? 0),
          reason: String(contrib.reason || 'Matched deterministic runtime rule.'),
          evidence_refs: this._uniqueBoundedRefs(
            Array.isArray(contrib.evidence_refs) ? contrib.evidence_refs : []
          ),
        });
      }
    }

    for (const match of matches) {
      const rule = isPlainObject(match.rule) ? match.rule : {};
      const ruleId = String(match.rule_id || rule.id || '');
      if (ruleId === '') {
        continue;
      }
      const ruleVersion = String(match.rule_version || rule.version || '0.1.0');
      const weight = this._resolveRuleWeight(rule);
      let reason = String(match.reason || 'Deterministic runtime rule threshold reached.').trim();
      if (reason === '') {
        reason = `Deterministic runtime rule ${ruleId} matched.`;
      }
      const newRefs = Array.isArray(match.evidence_refs) ? match.evidence_refs : [];

      if (byRule.has(ruleId)) {
        const existing = byRule.get(ruleId);
        existing.rule_version = ruleVersion;
        existing.value = Math.max(existing.value, weight);
        existing.reason = reason;
        existing.evidence_refs = this._uniqueBoundedRefs(existing.evidence_refs.concat(newRefs));
      } else {
        byRule.set(ruleId, {
          rule_id: ruleId,
          rule_version: ruleVersion,
          value: weight,
          reason,
          evidence_refs: this._uniqueBoundedRefs(newRefs),
        });
      }
    }

    const sortedRuleIds = Array.from(byRule.keys()).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const contributions = sortedRuleIds.map((rid) => byRule.get(rid));

    let rawScore = 0;
    for (const contrib of contributions) {
      rawScore += contrib.value;
    }
    const score = this._normalizeValue(rawScore);

    return {
      schema_version: RiskScorer.SCHEMA_VERSION,
      score,
      band: RiskScorer.scoreToBand(score),
      contributions,
      calculated_at: timestamp,
      model_version: RiskScorer.MODEL_VERSION,
    };
  }

  static scoreToBand(score) {
    if (score <= 0) {
      return 'informational';
    }
    if (score < 15) {
      return 'low';
    }
    if (score < 35) {
      return 'medium';
    }
    if (score < 60) {
      return 'high';
    }
    return 'critical';
  }

  _resolveRuleWeight(rule) {
    if (
      Object.prototype.hasOwnProperty.call(rule, 'risk_contribution') &&
      rule.risk_contribution !== null &&
      rule.risk_contribution !== undefined
    ) {
      return this._normalizeValue(rule.risk_contribution);
    }
    const severity = String(rule.severity || 'medium');
    const fallback = Object.prototype.hasOwnProperty.call(SEVERITY_DEFAULT_WEIGHTS, severity)
      ? SEVERITY_DEFAULT_WEIGHTS[severity]
      : 20;
    return this._normalizeValue(fallback);
  }

  _normalizeValue(val) {
    const parsed = Number(val);
    if (!Number.isFinite(parsed) || parsed <= 0) {
      return 0;
    }
    const rounded = Math.round((parsed + Number.EPSILON) * 100) / 100;
    return rounded === 0 ? 0 : rounded;
  }

  _uniqueBoundedRefs(refs) {
    const seen = new Set();
    for (const ref of refs) {
      if (typeof ref !== 'string' || ref === '') {
        continue;
      }
      seen.add(ref);
    }
    let unique = Array.from(seen);
    if (unique.length > RiskScorer.MAX_EVIDENCE_REFS_PER_CONTRIBUTION) {
      unique = unique.slice(-RiskScorer.MAX_EVIDENCE_REFS_PER_CONTRIBUTION);
    }
    return unique;
  }
}

module.exports = {
  RiskScorer,
};
