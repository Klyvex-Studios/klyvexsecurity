// SPDX-License-Identifier: MPL-2.0
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const {
  ShieldRuntime,
  PrivacyRedactor,
  RuleLoader,
  InMemoryStorageAdapter,
  JsonFileStorageAdapter,
  createExpressAdapter,
  ShieldError,
  InvalidEventError,
  InvalidRuleError,
  StorageError,
} = require('../src');

const TEST_HMAC_KEY = 'klyvex-php-runtime-deterministic-test-key-32b';

// -------------------------------------------------------------------------
// 1. Normalization & all 12 event types
// -------------------------------------------------------------------------
test('normalizes all 12 schema event types via convenience methods', () => {
  const rt = new ShieldRuntime({
    application_id: 'app_unit',
    hmac_key: TEST_HMAC_KEY,
  });

  const calls = {
    'auth.login_success': rt.recordLoginSuccess({
      source: '192.0.2.1',
      account: 'u1',
      status_code: 200,
    }),
    'auth.login_failure': rt.recordLoginFailure({
      source: '192.0.2.1',
      account: 'u1',
      status_code: 401,
    }),
    'auth.password_reset': rt.recordPasswordReset({
      source: '192.0.2.1',
      account: 'u1',
      status_code: 202,
    }),
    'authorization.denied': rt.recordAuthorizationDenied({
      source: '192.0.2.1',
      account: 'u1',
      status_code: 403,
    }),
    'request.observed': rt.recordRequestObserved({
      source: '192.0.2.1',
      route: '/api/items',
      method: 'get',
      status_class: '2xx',
    }),
    'request.malformed': rt.recordRequestMalformed({
      source: '192.0.2.1',
      route: '/api/items',
      method: 'post',
      status_code: 400,
    }),
    'session.created': rt.recordSessionCreated({
      source: '192.0.2.1',
      session: 'raw_s_1',
    }),
    'session.rotated': rt.recordSessionRotated({
      source: '192.0.2.1',
      session: 'raw_s_1',
    }),
    'session.invalidated': rt.recordSessionInvalidated({
      source: '192.0.2.1',
      session: 'raw_s_1',
    }),
    'admin.auth_success': rt.recordAdminAuthSuccess({
      source: '192.0.2.1',
      account: 'adm1',
      status_code: 200,
    }),
    'admin.auth_failure': rt.recordAdminAuthFailure({
      source: '192.0.2.1',
      account: 'adm1',
      status_code: 401,
    }),
    'admin.action': rt.recordAdminAction({
      source: '192.0.2.1',
      account: 'adm1',
      route: '/admin/audit',
      method: 'POST',
      outcome: 'success',
    }),
  };

  assert.equal(Object.keys(calls).length, 12);
  for (const [expectedType, result] of Object.entries(calls)) {
    const ev = result.event;
    assert.equal(ev.schema_version, '0.1.0');
    assert.equal(ev.event_version, '1');
    assert.equal(ev.event_type, expectedType);
    assert.equal(ev.application_id, 'app_unit');
    assert.match(ev.occurred_at, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    assert.equal(typeof ev.features, 'object');
    assert.ok(!Array.isArray(ev.features) && Object.keys(ev.features).length > 0);
    for (const fv of Object.values(ev.features)) {
      assert.ok(
        fv === null || ['string', 'number', 'boolean'].includes(typeof fv),
        'features values must be scalar or null'
      );
    }
  }
  assert.equal(calls['request.observed'].event.method, 'GET');
  assert.equal(calls['auth.login_failure'].event.status_class, '4xx');
});

// -------------------------------------------------------------------------
// 2. Privacy redaction & HMAC-SHA256 pseudonymization
// -------------------------------------------------------------------------
test('redacts prohibited secrets, headers, cookies, bodies, and query tokens', () => {
  const rt = new ShieldRuntime({
    application_id: 'app_privacy',
    hmac_key: TEST_HMAC_KEY,
  });

  const rawPassword = 'SuperSecretPassword!999';
  const rawApiKey = 'sk_live_998877665544332211';
  const rawBearer = 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456';
  const rawCookie = 'PHPSESSID=rawphpsession987654321';
  const rawPem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtoken\n-----END RSA PRIVATE KEY-----';
  const rawBody = '{"user":"alice","password":"SuperSecretPassword!999"}';
  const rawIp = '198.51.100.222';
  const rawEmail = 'alice.secret@example.com';
  const rawSession = 'raw-session-token-xyz-999';

  const result = rt.recordLoginFailure({
    source: rawIp,
    account: rawEmail,
    session: rawSession,
    route: '/auth/login?token=leak_in_query_123&email=alice@example.com#frag',
    method: 'POST',
    status_code: 401,
    password: rawPassword,
    authorization: rawBearer,
    cookie: rawCookie,
    request_body: rawBody,
    features: {
      password: rawPassword,
      api_key: rawApiKey,
      authorization: rawBearer,
      cookie: rawCookie,
      session_token: rawSession,
      private_key: rawPem,
      request_body: rawBody,
      benign_field_with_bearer: rawBearer,
      benign_field_with_pem: rawPem,
      benign_field_with_sk: rawApiKey,
      nested_disallowed: { a: 'b' },
      safe_reason_code: 'bad_password_hash',
      credential_material_present: false,
    },
    metadata: {
      environment: 'staging',
      authorization: rawBearer,
      nested: {
        safe_flag: true,
        cookie: rawCookie,
        secret_key: rawApiKey,
      },
    },
  });

  const event = result.event;
  const serialized = JSON.stringify(event);

  for (const forbidden of [
    rawPassword,
    rawApiKey,
    rawBearer,
    rawCookie,
    'BEGIN RSA PRIVATE KEY',
    rawBody,
    rawIp,
    rawEmail,
    rawSession,
    'leak_in_query_123',
    'frag',
  ]) {
    assert.ok(!serialized.includes(forbidden), `Must never leak raw secret/PII: ${forbidden}`);
  }

  assert.equal(event.route, '/auth/login');
  assert.match(event.source_key, /^src_[0-9a-f]{24}$/);
  assert.match(event.account_key, /^acct_[0-9a-f]{24}$/);
  assert.match(event.session_key, /^sess_[0-9a-f]{24}$/);
  assert.equal(event.features.safe_reason_code, 'bad_password_hash');
  assert.equal(event.features.credential_material_present, false);
  assert.ok(event.features.redacted_fields_count > 0);
  assert.equal(event.metadata.environment, 'staging');
  assert.equal(event.metadata.nested.safe_flag, true);
});

test('HMAC pseudonymization is deterministic, domain-separated, and fails closed on short keys', () => {
  assert.throws(() => new PrivacyRedactor(''), ShieldError);
  assert.throws(() => new PrivacyRedactor('short-key'), ShieldError);

  const r1 = new PrivacyRedactor(TEST_HMAC_KEY);
  const r2 = new PrivacyRedactor(TEST_HMAC_KEY);
  const rOther = new PrivacyRedactor('different-secret-hmac-key-for-testing-32b');

  assert.equal(r1.pseudonymizeSource('198.51.100.1'), r2.pseudonymizeSource('198.51.100.1'));
  assert.notEqual(r1.pseudonymizeSource('same-id'), rOther.pseudonymizeSource('same-id'));

  const srcHash = r1.pseudonymizeSource('same-id').slice(4);
  const acctHash = r1.pseudonymizeAccount('same-id').slice(5);
  const sessHash = r1.pseudonymizeSession('same-id').slice(5);
  assert.notEqual(srcHash, acctHash);
  assert.notEqual(acctHash, sessHash);
  assert.notEqual(srcHash, sessHash);
});

// -------------------------------------------------------------------------
// 3. Fail-closed input and rule validation
// -------------------------------------------------------------------------
test('fails closed on invalid event inputs and malformed rules', () => {
  const rt = new ShieldRuntime({ application_id: 'app_fail', hmac_key: TEST_HMAC_KEY });

  assert.throws(() => rt.record('unknown.event'), InvalidEventError);
  assert.throws(() => rt.recordRequestObserved({ status_class: '6xx' }), InvalidEventError);
  assert.throws(() => rt.recordRequestObserved({ status_code: 999 }), InvalidEventError);
  assert.throws(() => rt.recordRequestObserved({ outcome: 'maybe' }), InvalidEventError);
  assert.throws(() => rt.recordRequestObserved({ occurred_at: 'not-a-timestamp' }), InvalidEventError);
  assert.throws(
    () => rt.recordRequestObserved({ occurred_at: '2026-02-30T00:00:00Z' }),
    InvalidEventError
  );

  const loader = new RuleLoader();
  assert.throws(() => loader.loadFile('/nonexistent/klyvex/rules.json'), InvalidRuleError);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'klyvex_node_rule_test_'));
  const badJsonPath = path.join(tmpDir, 'bad.json');
  fs.writeFileSync(badJsonPath, '{not-json', 'utf8');
  try {
    assert.throws(() => loader.loadFile(badJsonPath), InvalidRuleError);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const validRules = loader.loadFile(RuleLoader.defaultRulesPath());

  const badIdRule = structuredClone(validRules[0]);
  badIdRule.id = 'BAD-RULE-ID';
  assert.throws(() => loader.loadFromArray([badIdRule]), InvalidRuleError);

  const negThreshold = structuredClone(validRules[0]);
  negThreshold.conditions.threshold = -1;
  assert.throws(() => loader.loadFromArray([negThreshold]), InvalidRuleError);

  const zeroWindow = structuredClone(validRules[0]);
  zeroWindow.conditions.window_seconds = 0;
  assert.throws(() => loader.loadFromArray([zeroWindow]), InvalidRuleError);

  const extraProp = structuredClone(validRules[0]);
  extraProp.unknown_field = 'nope';
  assert.throws(() => loader.loadFromArray([extraProp]), InvalidRuleError);

  assert.throws(() => loader.loadFromArray([validRules[0], validRules[0]]), InvalidRuleError);
  assert.throws(
    () => loader.applyTuning(validRules, { 'KLY-RT-001': { threshold: 0 } }),
    InvalidRuleError
  );
});

// -------------------------------------------------------------------------
// 4. All 5 Runtime Rules (KLY-RT-001 .. KLY-RT-005)
// -------------------------------------------------------------------------
test('KLY-RT-001 detects auth brute force and updates existing open incident without double-counting', () => {
  const rt = new ShieldRuntime({ application_id: 'app_rt1', hmac_key: TEST_HMAC_KEY });
  const t0 = 1791032400;

  for (let i = 0; i < 4; i += 1) {
    const res = rt.recordLoginFailure({
      source: '198.51.100.5',
      account: 'bob',
      occurred_at: t0 + i * 10,
    });
    assert.equal(res.risk.score, 0);
    assert.equal(res.risk.band, 'informational');
    assert.equal(res.incident, null);
  }

  const res5 = rt.recordLoginFailure({
    source: '198.51.100.5',
    account: 'bob',
    occurred_at: t0 + 40,
  });
  assert.notEqual(res5.incident, null);
  assert.equal(res5.incident.risk.score, 35);
  assert.equal(res5.incident.risk.band, 'high');
  assert.deepEqual(res5.incident.rule_ids, ['KLY-RT-001']);
  assert.equal(res5.incident.classification, 'authentication_abuse');
  assert.equal(res5.incident.evidence_refs.length, 5);

  const res6 = rt.recordLoginFailure({
    source: '198.51.100.5',
    account: 'bob',
    occurred_at: t0 + 50,
  });
  assert.equal(res6.incident.incident_id, res5.incident.incident_id);
  assert.equal(res6.incident.risk.score, 35);
  assert.equal(res6.incident.evidence_refs.length, 6);
  assert.equal(res6.incident.timeline.length, 2);
  assert.equal(rt.getIncidents().length, 1);
});

test('KLY-RT-002 detects repeated authorization denials', () => {
  const rt = new ShieldRuntime({ application_id: 'app_rt2', hmac_key: TEST_HMAC_KEY });
  const t0 = 1791032400;
  let last = null;
  for (let i = 0; i < 5; i += 1) {
    last = rt.recordAuthorizationDenied({
      account: 'lowpriv',
      source: '198.51.100.6',
      route: '/admin/export',
      occurred_at: t0 + i * 5,
    });
  }
  assert.notEqual(last.incident, null);
  assert.deepEqual(last.incident.rule_ids, ['KLY-RT-002']);
  assert.equal(last.incident.risk.score, 25);
  assert.equal(last.incident.risk.band, 'medium');
});

test('KLY-RT-003 detects admin auth failure burst with critical band', () => {
  const rt = new ShieldRuntime({ application_id: 'app_rt3', hmac_key: TEST_HMAC_KEY });
  const t0 = 1791032400;
  let last = null;
  for (let i = 0; i < 3; i += 1) {
    last = rt.recordAdminAuthFailure({
      source: '198.51.100.7',
      account: 'superadmin',
      route: '/admin/login',
      occurred_at: t0 + i * 5,
    });
  }
  assert.notEqual(last.incident, null);
  assert.deepEqual(last.incident.rule_ids, ['KLY-RT-003']);
  assert.equal(last.incident.risk.score, 60);
  assert.equal(last.incident.risk.band, 'critical');
});

test('KLY-RT-004 detects malformed request burst', () => {
  const rt = new ShieldRuntime({ application_id: 'app_rt4', hmac_key: TEST_HMAC_KEY });
  const t0 = 1791032400;
  let last = null;
  for (let i = 0; i < 10; i += 1) {
    last = rt.recordRequestMalformed({
      source: '198.51.100.8',
      route: '/api/submit',
      status_code: 400,
      occurred_at: t0 + i * 2,
    });
  }
  assert.notEqual(last.incident, null);
  assert.deepEqual(last.incident.rule_ids, ['KLY-RT-004']);
  assert.equal(last.incident.risk.score, 20);
  assert.equal(last.incident.risk.band, 'medium');
});

test('KLY-RT-005 detects missing session rotation and rapid invalidations while passing rotated sessions', () => {
  const rt = new ShieldRuntime({ application_id: 'app_rt5', hmac_key: TEST_HMAC_KEY });
  const t0 = 1791032400;

  // Safe flow: session created -> login -> rotated -> admin action => no incident.
  rt.recordSessionCreated({ source: '198.51.100.9', session: 'sess-good', occurred_at: t0 });
  rt.recordLoginSuccess({
    source: '198.51.100.9',
    account: 'u_ok',
    session: 'sess-good',
    occurred_at: t0 + 2,
  });
  rt.recordSessionRotated({
    source: '198.51.100.9',
    account: 'u_ok',
    session: 'sess-good',
    occurred_at: t0 + 3,
  });
  const safeRes = rt.recordAdminAction({
    source: '198.51.100.9',
    account: 'u_ok',
    session: 'sess-good',
    occurred_at: t0 + 5,
  });
  assert.equal(safeRes.incident, null);

  // Vulnerable flow A: unrotated pre-existing session reused for admin action.
  rt.recordSessionCreated({
    source: '198.51.100.10',
    session: 'sess-bad-1',
    occurred_at: t0 + 10,
  });
  rt.recordLoginSuccess({
    source: '198.51.100.10',
    account: 'u_bad',
    session: 'sess-bad-1',
    occurred_at: t0 + 12,
  });
  const badRes = rt.recordAdminAction({
    source: '198.51.100.10',
    account: 'u_bad',
    session: 'sess-bad-1',
    occurred_at: t0 + 15,
  });
  assert.notEqual(badRes.incident, null);
  assert.deepEqual(badRes.incident.rule_ids, ['KLY-RT-005']);
  assert.equal(badRes.incident.metadata.trigger_mode, 'missing_session_rotation');

  // Vulnerable flow B: explicit session_rotated = false on login success.
  const explicitRes = rt.recordLoginSuccess({
    source: '198.51.100.11',
    account: 'u_bad2',
    session: 'sess-bad-2',
    features: { session_rotated: false },
    occurred_at: t0 + 20,
  });
  assert.notEqual(explicitRes.incident, null);

  // Vulnerable flow C: rapid session invalidation burst (3 events).
  let invRes = null;
  for (let i = 0; i < 3; i += 1) {
    invRes = rt.recordSessionInvalidated({
      source: '198.51.100.12',
      account: 'u_inv',
      session: `sess-inv-${i}`,
      occurred_at: t0 + 30 + i * 2,
    });
  }
  assert.notEqual(invRes.incident, null);
  assert.equal(invRes.incident.metadata.trigger_mode, 'rapid_invalidation');
});

test('KLY-RT-006 detects BOLA distinct resource enumeration while passing repeated access to same resource', () => {
  const rt = new ShieldRuntime({ application_id: 'app_bola', hmac_key: TEST_HMAC_KEY });
  const t0 = 1791032400;

  for (let i = 0; i < 35; i += 1) {
    const safe = rt.recordResourceAccess({
      source: '198.51.100.61',
      session: 'sess-same-res',
      resource_id: 'passport-0001',
      route: '/api/passports/1',
      method: 'GET',
      status_code: 200,
      occurred_at: t0 + i,
    });
    assert.equal(safe.incident, null);
    assert.equal(JSON.stringify(safe).includes('passport-0001'), false);
  }

  let res = null;
  for (let i = 0; i < 30; i += 1) {
    res = rt.recordResourceAccess({
      source: '203.0.113.61',
      session: 'sess-scraper',
      resource_id: `passport-${i}`,
      route: `/api/passports/${i}`,
      method: 'GET',
      status_code: 200,
      occurred_at: t0 + 100 + i,
    });
  }
  assert.notEqual(res.incident, null);
  assert.deepEqual(res.incident.rule_ids, ['KLY-RT-006']);
  assert.equal(res.risk.band, 'critical');
  assert.equal(res.incident.metadata.trigger_mode, 'distinct_target_threshold');
});

test('KLY-RT-007 detects missing-idempotency mutation bursts while passing idempotent requests', () => {
  const rt = new ShieldRuntime({ application_id: 'app_race', hmac_key: TEST_HMAC_KEY });
  const t0 = 1791032400;

  for (let i = 0; i < 5; i += 1) {
    const safe = rt.recordStateMutation({
      source: '198.51.100.71',
      session: 'sess-idem-ok',
      route: '/pay/charge',
      method: 'POST',
      idempotency_key: `idem-secret-token-${i}`,
      occurred_at: t0 + i,
    });
    assert.equal(safe.incident, null);
    assert.equal(JSON.stringify(safe).includes('idem-secret-token-'), false);
  }

  let res = null;
  for (let i = 0; i < 3; i += 1) {
    res = rt.recordStateMutation({
      source: '203.0.113.71',
      session: 'sess-race-burst',
      route: '/pay/charge',
      method: 'POST',
      occurred_at: t0 + 20 + i,
    });
  }
  assert.notEqual(res.incident, null);
  assert.deepEqual(res.incident.rule_ids, ['KLY-RT-007']);
  assert.equal(res.risk.band, 'high');
});

// -------------------------------------------------------------------------
// 5. Sliding-window expiry & bounded memory eviction
// -------------------------------------------------------------------------
test('correlation window expires stale events and prevents false positives', () => {
  const rt = new ShieldRuntime({
    application_id: 'app_win',
    hmac_key: TEST_HMAC_KEY,
    rule_tuning: {
      'KLY-RT-001': { threshold: 5, window_seconds: 60 },
    },
  });
  const t0 = 1791032400;

  for (let i = 0; i < 4; i += 1) {
    rt.recordLoginFailure({ source: '198.51.100.55', occurred_at: t0 + i * 5 });
  }
  const afterExpiry = rt.recordLoginFailure({
    source: '198.51.100.55',
    occurred_at: t0 + 120,
  });
  assert.equal(afterExpiry.incident, null);
  assert.equal(afterExpiry.risk.score, 0);
});

test('bounded memory eviction strictly enforces key, bucket, and session caps', () => {
  const rt = new ShieldRuntime({
    application_id: 'app_bound',
    hmac_key: TEST_HMAC_KEY,
    max_keys_per_rule: 5,
    max_events_per_bucket: 4,
    max_tracked_sessions: 5,
  });
  const t0 = 1791032400;

  for (let i = 0; i < 25; i += 1) {
    rt.recordLoginFailure({ source: `198.51.100.${i}`, occurred_at: t0 + i });
  }
  for (let i = 0; i < 12; i += 1) {
    rt.recordLoginFailure({ source: '203.0.113.200', occurred_at: t0 + 30 + i });
  }
  for (let i = 0; i < 15; i += 1) {
    rt.recordSessionCreated({ session: `sess-cap-${i}`, occurred_at: t0 + 50 + i });
  }

  const stats = rt.getCorrelationStats();
  assert.ok((stats.tracked_keys_by_rule['KLY-RT-001'] || 0) <= 5);
  assert.ok(stats.total_tracked_events <= 20);
  assert.ok(stats.tracked_sessions <= 5);
});

// -------------------------------------------------------------------------
// 6. Incident lifecycle status transitions
// -------------------------------------------------------------------------
test('incident status transitions update timeline and closed incidents do not absorb new bursts', () => {
  const rt = new ShieldRuntime({
    application_id: 'app_life',
    hmac_key: TEST_HMAC_KEY,
    rule_tuning: { 'KLY-RT-003': { threshold: 2, window_seconds: 60 } },
  });
  const t0 = 1791032400;

  rt.recordAdminAuthFailure({ source: '203.0.113.77', occurred_at: t0 });
  const res = rt.recordAdminAuthFailure({ source: '203.0.113.77', occurred_at: t0 + 2 });
  const incId = res.incident.incident_id;

  const closed = rt.updateIncidentStatus(
    incId,
    'closed',
    'Mitigated via firewall rule.',
    '2026-10-03T13:02:00Z'
  );
  assert.equal(closed.status, 'closed');
  assert.equal(closed.timeline[closed.timeline.length - 1].type, 'incident.status_changed');

  assert.throws(() => rt.updateIncidentStatus(incId, 'invalid_status'), ShieldError);

  const resNew = rt.recordAdminAuthFailure({ source: '203.0.113.77', occurred_at: t0 + 5 });
  assert.notEqual(resNew.incident.incident_id, incId);
  assert.equal(rt.getIncidents().length, 2);
});

// -------------------------------------------------------------------------
// 7. InMemory & JsonFile Storage Adapters
// -------------------------------------------------------------------------
test('InMemoryStorageAdapter enforces bounded retention and filters accurately', () => {
  const storage = new InMemoryStorageAdapter(5, 2);
  const rt = new ShieldRuntime({
    application_id: 'app_mem',
    hmac_key: TEST_HMAC_KEY,
    storage,
    rule_tuning: { 'KLY-RT-003': { threshold: 1, window_seconds: 60 } },
  });

  for (let i = 0; i < 8; i += 1) {
    rt.recordAdminAuthFailure({ source: `198.51.100.${i}`, occurred_at: 1791032400 + i });
  }
  assert.equal(rt.getEvents({}, 100).length, 5);
  assert.equal(rt.getIncidents({}, 100).length, 2);
});

test('JsonFileStorageAdapter persists atomically, bounds retention, and fails closed on unsafe/corrupted files', () => {
  const tmpDir = fs.mkdtempSync(
    path.join(os.tmpdir(), `klyvex_node_store_${crypto.randomBytes(4).toString('hex')}_`)
  );
  const storePath = path.join(tmpDir, 'shield_state.json');

  try {
    assert.throws(
      () => new JsonFileStorageAdapter(`${tmpDir}/../escape.json`),
      StorageError
    );
    assert.throws(() => new JsonFileStorageAdapter(path.join(tmpDir, 'store.txt')), StorageError);
    assert.throws(() => new JsonFileStorageAdapter(''), StorageError);

    const storage = new JsonFileStorageAdapter(storePath, 6, 3);
    const rt = new ShieldRuntime({
      application_id: 'app_json',
      hmac_key: TEST_HMAC_KEY,
      storage,
      rule_tuning: { 'KLY-RT-003': { threshold: 2, window_seconds: 300 } },
    });

    const t0 = 1791032400;
    for (let i = 0; i < 8; i += 1) {
      rt.recordAdminAuthFailure({
        source: '198.51.100.99',
        account: 'admin',
        occurred_at: t0 + i,
      });
    }

    const files = fs.readdirSync(tmpDir);
    assert.deepEqual(files, ['shield_state.json']);

    const reloaded = new JsonFileStorageAdapter(storePath, 6, 3);
    assert.equal(reloaded.getEvents({}, 100).length, 6);
    assert.equal(reloaded.getIncidents({}, 100).length, 1);

    const rawDisk = fs.readFileSync(storePath, 'utf8');
    assert.ok(!rawDisk.includes('198.51.100.99'));

    const corruptPath = path.join(tmpDir, 'corrupt.json');
    fs.writeFileSync(corruptPath, '{corrupted json', 'utf8');
    assert.throws(() => new JsonFileStorageAdapter(corruptPath), StorageError);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

// -------------------------------------------------------------------------
// 8. Thin Express / HTTP middleware adapter (zero external dependency)
// -------------------------------------------------------------------------
test('createExpressAdapter records privacy-minimized HTTP outcomes and triggers rules', () => {
  const rt = new ShieldRuntime({
    application_id: 'app_express',
    hmac_key: TEST_HMAC_KEY,
    rule_tuning: { 'KLY-RT-002': { threshold: 2, window_seconds: 300 } },
  });

  const results = [];
  const middleware = createExpressAdapter(rt, {
    getAccount: (req) => req.user?.id || null,
    onResult: (res) => results.push(res),
  });

  function invokeMockRequest(req, statusCode) {
    const res = new EventEmitter();
    res.statusCode = statusCode;
    let nextCalled = false;
    middleware(req, res, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    res.emit('finish');
  }

  // Normal 200 request with query token and auth header (never leaked).
  invokeMockRequest(
    {
      ip: '198.51.100.88',
      method: 'GET',
      url: '/api/profile?token=super_secret_query_token',
      headers: {
        authorization: 'Bearer secret_jwt_token_value',
        cookie: 'connect.sid=raw_express_sid',
      },
      user: { id: 'usr_42' },
    },
    200
  );

  // Two 403 authorization denials -> triggers KLY-RT-002.
  for (let i = 0; i < 2; i += 1) {
    invokeMockRequest(
      {
        ip: '198.51.100.88',
        method: 'DELETE',
        baseUrl: '/api/admin',
        route: { path: '/users/:id' },
        user: { id: 'usr_42' },
      },
      403
    );
  }

  // Malformed 400 request.
  invokeMockRequest(
    {
      socket: { remoteAddress: '198.51.100.89' },
      method: 'POST',
      path: '/api/orders',
    },
    400
  );

  assert.equal(results.length, 4);
  assert.equal(results[0].event.event_type, 'request.observed');
  assert.equal(results[0].event.route, '/api/profile');
  assert.equal(results[1].event.event_type, 'authorization.denied');
  assert.equal(results[2].event.event_type, 'authorization.denied');
  assert.notEqual(results[2].incident, null);
  assert.deepEqual(results[2].incident.rule_ids, ['KLY-RT-002']);
  assert.equal(results[3].event.event_type, 'request.malformed');

  const serializedAll = JSON.stringify(rt.getEvents({}, 100));
  for (const forbidden of [
    'super_secret_query_token',
    'secret_jwt_token_value',
    'raw_express_sid',
    '198.51.100.88',
    'usr_42',
  ]) {
    assert.ok(!serializedAll.includes(forbidden), `Express adapter must not leak: ${forbidden}`);
  }
});
