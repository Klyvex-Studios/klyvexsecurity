// SPDX-License-Identifier: MPL-2.0
'use strict';

/**
 * CLI parity harness for the Node.js Shield Runtime.
 *
 * Modes:
 *   --emit-samples [--app-id <id>] [--hmac-key <key>]
 *     Emits the exact representative 12-event / 5-rule sample bundle matching
 *     runtime/php/tests/run_tests.php --emit-samples for JSON Schema and
 *     cross-runtime parity verification.
 *
 *   --run-scenarios
 *     Reads a JSON scenario suite from stdin and executes each scenario through
 *     ShieldRuntime, writing deterministic JSON results to stdout.
 */

const fs = require('node:fs');
const { ShieldRuntime } = require('../src');

const DEFAULT_HMAC_KEY = 'klyvex-node-runtime-deterministic-test-key-32b';
const DEFAULT_APP_ID = 'app_node_samples';

function parseArg(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < argv.length) {
    return argv[idx + 1];
  }
  return fallback;
}

function emitSamples(appId, hmacKey) {
  const runtime = new ShieldRuntime({
    application_id: appId,
    hmac_key: hmacKey,
  });

  const baseTs = 1791032400; // 2026-10-03T13:00:00Z
  const events = [];
  const risks = [];
  const incidents = [];

  const allTypesPayloads = [
    [
      'auth.login_success',
      {
        source: '198.51.100.10',
        account: 'alice@example.test',
        session: 'sess-clean-1',
        route: '/login?next=/home',
        method: 'POST',
        status_code: 200,
        features: { mfa_verified: true, session_rotated: true },
        metadata: { environment: 'test' },
      },
    ],
    [
      'auth.login_failure',
      {
        source: '198.51.100.20',
        account: 'bob@example.test',
        route: '/login',
        method: 'POST',
        status_code: 401,
        features: { reason_class: 'invalid_credentials' },
      },
    ],
    [
      'auth.password_reset',
      {
        source: '198.51.100.21',
        account: 'bob@example.test',
        route: '/password/reset',
        method: 'POST',
        status_code: 202,
        features: { password_reset_requested: true },
      },
    ],
    [
      'authorization.denied',
      {
        source: '198.51.100.30',
        account: 'carol@example.test',
        route: '/api/v1/billing/export',
        method: 'GET',
        status_code: 403,
        features: { permission_class: 'billing.export' },
      },
    ],
    [
      'request.observed',
      {
        source: '198.51.100.40',
        route: '/health',
        method: 'GET',
        status_code: 200,
      },
    ],
    [
      'request.malformed',
      {
        source: '198.51.100.50',
        route: '/api/v1/orders',
        method: 'POST',
        status_code: 400,
        features: { parse_error_class: 'invalid_json' },
      },
    ],
    [
      'session.created',
      {
        source: '198.51.100.60',
        session: 'sess-life-1',
        route: '/login',
        method: 'GET',
        status_code: 200,
      },
    ],
    [
      'session.rotated',
      {
        source: '198.51.100.60',
        account: 'dana@example.test',
        session: 'sess-life-1',
        route: '/login',
        method: 'POST',
        status_code: 200,
      },
    ],
    [
      'session.invalidated',
      {
        source: '198.51.100.61',
        account: 'erin@example.test',
        session: 'sess-inv-1',
        route: '/logout',
        method: 'POST',
        status_code: 204,
      },
    ],
    [
      'admin.auth_success',
      {
        source: '198.51.100.70',
        account: 'admin1@example.test',
        session: 'sess-adm-ok',
        route: '/admin/login',
        method: 'POST',
        status_code: 200,
        features: { session_rotated: true },
      },
    ],
    [
      'admin.auth_failure',
      {
        source: '198.51.100.71',
        account: 'admin1@example.test',
        route: '/admin/login',
        method: 'POST',
        status_code: 401,
      },
    ],
    [
      'admin.action',
      {
        source: '198.51.100.70',
        account: 'admin1@example.test',
        session: 'sess-adm-ok',
        route: '/admin/roles/update',
        method: 'POST',
        status_code: 200,
        outcome: 'success',
      },
    ],
  ];

  allTypesPayloads.forEach(([type, payload], idx) => {
    const res = runtime.record(type, { ...payload, occurred_at: baseTs + idx });
    events.push(res.event);
    if (idx === 0) {
      risks.push(res.risk);
    }
  });

  // Trigger KLY-RT-001 (5 auth failures -> high incident, then 6th updates it + status transition).
  const rt1 = new ShieldRuntime({ application_id: appId, hmac_key: hmacKey });
  let res1 = null;
  for (let i = 0; i < 6; i += 1) {
    res1 = rt1.recordLoginFailure({
      source: '203.0.113.10',
      account: 'victim@example.test',
      route: '/login',
      method: 'POST',
      status_code: 401,
      occurred_at: baseTs + 100 + i * 5,
    });
  }
  risks.push(res1.risk);
  const updatedInc1 = rt1.updateIncidentStatus(
    res1.incident.incident_id,
    'investigating',
    'Analyst reviewing pseudonymous source timeline.',
    '2026-10-03T13:05:00Z'
  );
  incidents.push(updatedInc1);

  // Trigger KLY-RT-002 (5 authorization denials -> medium incident).
  const rt2 = new ShieldRuntime({ application_id: appId, hmac_key: hmacKey });
  let res2 = null;
  for (let i = 0; i < 5; i += 1) {
    res2 = rt2.recordAuthorizationDenied({
      source: '203.0.113.20',
      account: 'probe@example.test',
      route: '/api/v1/admin/users',
      method: 'GET',
      status_code: 403,
      occurred_at: baseTs + 200 + i * 4,
    });
  }
  risks.push(res2.risk);
  incidents.push(res2.incident);

  // Trigger KLY-RT-003 (3 admin auth failures -> critical incident).
  const rt3 = new ShieldRuntime({ application_id: appId, hmac_key: hmacKey });
  let res3 = null;
  for (let i = 0; i < 3; i += 1) {
    res3 = rt3.recordAdminAuthFailure({
      source: '203.0.113.30',
      account: 'root-admin@example.test',
      route: '/admin/login',
      method: 'POST',
      status_code: 401,
      occurred_at: baseTs + 300 + i * 3,
    });
  }
  risks.push(res3.risk);
  incidents.push(res3.incident);

  // Trigger KLY-RT-004 (10 malformed requests -> medium incident).
  const rt4 = new ShieldRuntime({ application_id: appId, hmac_key: hmacKey });
  let res4 = null;
  for (let i = 0; i < 10; i += 1) {
    res4 = rt4.recordRequestMalformed({
      source: '203.0.113.40',
      route: '/api/v1/search',
      method: 'POST',
      status_code: 400,
      occurred_at: baseTs + 400 + i * 2,
    });
  }
  risks.push(res4.risk);
  incidents.push(res4.incident);

  // Trigger KLY-RT-005 (missing session rotation after auth -> high incident).
  const rt5 = new ShieldRuntime({ application_id: appId, hmac_key: hmacKey });
  rt5.recordSessionCreated({
    source: '203.0.113.50',
    session: 'raw-session-unrotated',
    occurred_at: baseTs + 500,
  });
  rt5.recordLoginSuccess({
    source: '203.0.113.50',
    account: 'user5@example.test',
    session: 'raw-session-unrotated',
    occurred_at: baseTs + 505,
  });
  const res5 = rt5.recordAdminAction({
    source: '203.0.113.50',
    account: 'user5@example.test',
    session: 'raw-session-unrotated',
    route: '/admin/settings',
    method: 'POST',
    status_code: 200,
    occurred_at: baseTs + 510,
  });
  risks.push(res5.risk);
  incidents.push(res5.incident);

  // Trigger KLY-RT-006 (30 distinct resource accesses with 200 OK -> critical BOLA incident).
  const rt6 = new ShieldRuntime({ application_id: appId, hmac_key: hmacKey });
  let res6 = null;
  for (let i = 0; i < 30; i += 1) {
    res6 = rt6.recordResourceAccess({
      source: '203.0.113.60',
      session: 'raw-sess-bola',
      resource_id: `student-rec-${i}`,
      route: `/api/v1/students/${i}`,
      method: 'GET',
      status_code: 200,
      occurred_at: baseTs + 600 + i,
    });
  }
  risks.push(res6.risk);
  incidents.push(res6.incident);

  // Trigger KLY-RT-007 (3 rapid POST /pay mutations without idempotency_key -> high race risk incident).
  const rt7 = new ShieldRuntime({ application_id: appId, hmac_key: hmacKey });
  let res7 = null;
  for (let i = 0; i < 3; i += 1) {
    res7 = rt7.recordStateMutation({
      source: '203.0.113.70',
      account: 'user7@example.test',
      session: 'raw-sess-race',
      route: '/pay/checkout',
      method: 'POST',
      status_code: 200,
      occurred_at: baseTs + 700 + i,
    });
  }
  risks.push(res7.risk);
  incidents.push(res7.incident);

  const output = {
    events,
    risks,
    incidents,
    rules: runtime.getRules(),
  };

  process.stdout.write(JSON.stringify(output, null, 2) + '\n');
}

function runScenariosFromStdin() {
  const raw = fs.readFileSync(0, 'utf8');
  const spec = JSON.parse(raw);
  const hmacKey = spec.hmac_key;
  const defaultAppId = spec.application_id;
  const results = {};

  for (const scenario of spec.scenarios) {
    const rtConfig = {
      application_id: scenario.application_id || defaultAppId,
      hmac_key: hmacKey,
    };
    if (scenario.rule_tuning) {
      rtConfig.rule_tuning = scenario.rule_tuning;
    }
    if (scenario.max_keys_per_rule !== undefined) {
      rtConfig.max_keys_per_rule = scenario.max_keys_per_rule;
    }
    if (scenario.max_events_per_bucket !== undefined) {
      rtConfig.max_events_per_bucket = scenario.max_events_per_bucket;
    }
    if (scenario.max_tracked_sessions !== undefined) {
      rtConfig.max_tracked_sessions = scenario.max_tracked_sessions;
    }

    const rt = new ShieldRuntime(rtConfig);
    const stepOutputs = [];
    let lastIncidentId = null;

    for (const step of scenario.steps) {
      if (step.op === 'record') {
        const res = rt.record(step.event_type, step.payload || {});
        if (res.incident) {
          lastIncidentId = res.incident.incident_id;
        }
        stepOutputs.push({
          op: 'record',
          event: res.event,
          risk: res.risk,
          incident: res.incident,
          match_rule_ids: res.matches.map((m) => m.rule_id),
        });
      } else if (step.op === 'update_incident_status') {
        const targetId = step.incident_id || lastIncidentId;
        const updated = rt.updateIncidentStatus(
          targetId,
          step.status,
          step.summary ?? null,
          step.occurred_at ?? null
        );
        stepOutputs.push({
          op: 'update_incident_status',
          incident: updated,
        });
      } else {
        throw new Error(`Unknown scenario step op: ${step.op}`);
      }
    }

    results[scenario.name] = {
      steps: stepOutputs,
      incidents: rt.getIncidents({}, 100),
      stats: rt.getCorrelationStats(),
    };
  }

  process.stdout.write(JSON.stringify({ results }, null, 2) + '\n');
}

const argv = process.argv.slice(2);
if (argv.includes('--emit-samples')) {
  const appId = parseArg(argv, '--app-id', DEFAULT_APP_ID);
  const hmacKey = parseArg(argv, '--hmac-key', DEFAULT_HMAC_KEY);
  emitSamples(appId, hmacKey);
} else if (argv.includes('--run-scenarios')) {
  runScenariosFromStdin();
} else {
  process.stderr.write(
    'Usage: node emit_parity.cjs (--emit-samples [--app-id ID] [--hmac-key KEY] | --run-scenarios)\n'
  );
  process.exit(2);
}
