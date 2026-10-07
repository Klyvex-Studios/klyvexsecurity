// SPDX-License-Identifier: MPL-2.0
'use strict';

const { SEVERITIES } = require('./core.js');

// Scanner implementations are deliberately deferred to issue #5 and later.
// A scanner is { id: string, run(context): Finding[] }; it must return
// schema-compatible, redacted evidence and use stable finding IDs.
const SCANNERS = Object.freeze([]);

function collectFindings(context, registry = SCANNERS) {
  const findings = [];
  const ids = new Set();
  const scannerIds = new Set();

  for (const scanner of registry) {
    if (!scanner || typeof scanner.id !== 'string' || !scanner.id ||
        typeof scanner.run !== 'function' || scannerIds.has(scanner.id)) {
      throw new Error('Invalid or duplicate scanner registration.');
    }
    scannerIds.add(scanner.id);
    const produced = scanner.run(context);
    if (!Array.isArray(produced)) {
      throw new Error('A scanner must return an array of findings.');
    }
    for (const finding of produced) {
      if (!finding || typeof finding.finding_id !== 'string' || !finding.finding_id ||
          typeof finding.rule_id !== 'string' || !SEVERITIES.includes(finding.severity)) {
        throw new Error('Scanner returned an invalid finding envelope.');
      }
      if (!ids.has(finding.finding_id)) {
        ids.add(finding.finding_id);
        findings.push(finding);
      }
    }
  }

  findings.sort((a, b) =>
    SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity) ||
    a.rule_id.localeCompare(b.rule_id, 'en') ||
    a.finding_id.localeCompare(b.finding_id, 'en')
  );
  return { findings, scanners_executed: [...scannerIds] };
}

function meetsThreshold(finding, failOn) {
  return SEVERITIES.indexOf(finding.severity) >= SEVERITIES.indexOf(failOn);
}

module.exports = { SCANNERS, collectFindings, meetsThreshold };
