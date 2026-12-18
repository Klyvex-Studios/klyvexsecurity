<?php
// SPDX-License-Identifier: MPL-2.0

declare(strict_types=1);

require_once dirname(__DIR__) . '/autoload.php';

use Klyvex\Shield\EventNormalizer;
use Klyvex\Shield\Exception\InvalidEventException;
use Klyvex\Shield\Exception\InvalidRuleException;
use Klyvex\Shield\Exception\ShieldException;
use Klyvex\Shield\Exception\StorageException;
use Klyvex\Shield\PrivacyRedactor;
use Klyvex\Shield\RuleLoader;
use Klyvex\Shield\ShieldRuntime;
use Klyvex\Shield\UpdateClient;
use Klyvex\Shield\Storage\InMemoryStorageAdapter;
use Klyvex\Shield\Storage\JsonFileStorageAdapter;

const TEST_HMAC_KEY = 'klyvex-php-runtime-deterministic-test-key-32b';

/**
 * Emit representative PHP-generated JSON artifacts for cross-schema verification.
 */
function emitSamples(): void
{
    $runtime = new ShieldRuntime([
        'application_id' => 'app_php_samples',
        'hmac_key' => TEST_HMAC_KEY,
    ]);

    $baseTs = 1791032400; // 2026-10-03T13:00:00Z
    $events = [];
    $risks = [];
    $incidents = [];

    // Sample all 12 event types cleanly.
    $allTypesPayloads = [
        ['auth.login_success', ['source' => '198.51.100.10', 'account' => 'alice@example.test', 'session' => 'sess-clean-1', 'route' => '/login?next=/home', 'method' => 'POST', 'status_code' => 200, 'features' => ['mfa_verified' => true, 'session_rotated' => true], 'metadata' => ['environment' => 'test']]],
        ['auth.login_failure', ['source' => '198.51.100.20', 'account' => 'bob@example.test', 'route' => '/login', 'method' => 'POST', 'status_code' => 401, 'features' => ['reason_class' => 'invalid_credentials']]],
        ['auth.password_reset', ['source' => '198.51.100.21', 'account' => 'bob@example.test', 'route' => '/password/reset', 'method' => 'POST', 'status_code' => 202, 'features' => ['password_reset_requested' => true]]],
        ['authorization.denied', ['source' => '198.51.100.30', 'account' => 'carol@example.test', 'route' => '/api/v1/billing/export', 'method' => 'GET', 'status_code' => 403, 'features' => ['permission_class' => 'billing.export']]],
        ['request.observed', ['source' => '198.51.100.40', 'route' => '/health', 'method' => 'GET', 'status_code' => 200]],
        ['request.malformed', ['source' => '198.51.100.50', 'route' => '/api/v1/orders', 'method' => 'POST', 'status_code' => 400, 'features' => ['parse_error_class' => 'invalid_json']]],
        ['session.created', ['source' => '198.51.100.60', 'session' => 'sess-life-1', 'route' => '/login', 'method' => 'GET', 'status_code' => 200]],
        ['session.rotated', ['source' => '198.51.100.60', 'account' => 'dana@example.test', 'session' => 'sess-life-1', 'route' => '/login', 'method' => 'POST', 'status_code' => 200]],
        ['session.invalidated', ['source' => '198.51.100.61', 'account' => 'erin@example.test', 'session' => 'sess-inv-1', 'route' => '/logout', 'method' => 'POST', 'status_code' => 204]],
        ['admin.auth_success', ['source' => '198.51.100.70', 'account' => 'admin1@example.test', 'session' => 'sess-adm-ok', 'route' => '/admin/login', 'method' => 'POST', 'status_code' => 200, 'features' => ['session_rotated' => true]]],
        ['admin.auth_failure', ['source' => '198.51.100.71', 'account' => 'admin1@example.test', 'route' => '/admin/login', 'method' => 'POST', 'status_code' => 401]],
        ['admin.action', ['source' => '198.51.100.70', 'account' => 'admin1@example.test', 'session' => 'sess-adm-ok', 'route' => '/admin/roles/update', 'method' => 'POST', 'status_code' => 200, 'outcome' => 'success']],
    ];

    foreach ($allTypesPayloads as $idx => [$type, $payload]) {
        $payload['occurred_at'] = $baseTs + $idx;
        $res = $runtime->record($type, $payload);
        $events[] = $res['event'];
        if ($idx === 0) {
            $risks[] = $res['risk']; // informational (score 0)
        }
    }

    // Trigger KLY-RT-001 (5 auth failures -> high incident, then 6th updates it + status transition).
    $rt1 = new ShieldRuntime(['application_id' => 'app_php_samples', 'hmac_key' => TEST_HMAC_KEY]);
    $res1 = null;
    for ($i = 0; $i < 6; $i++) {
        $res1 = $rt1->recordLoginFailure([
            'source' => '203.0.113.10',
            'account' => 'victim@example.test',
            'route' => '/login',
            'method' => 'POST',
            'status_code' => 401,
            'occurred_at' => $baseTs + 100 + $i * 5,
        ]);
    }
    $risks[] = $res1['risk'];
    $updatedInc1 = $rt1->updateIncidentStatus(
        $res1['incident']['incident_id'],
        'investigating',
        'Analyst reviewing pseudonymous source timeline.',
        '2026-10-03T13:05:00Z'
    );
    $incidents[] = $updatedInc1;

    // Trigger KLY-RT-002 (5 authorization denials -> medium incident).
    $rt2 = new ShieldRuntime(['application_id' => 'app_php_samples', 'hmac_key' => TEST_HMAC_KEY]);
    $res2 = null;
    for ($i = 0; $i < 5; $i++) {
        $res2 = $rt2->recordAuthorizationDenied([
            'source' => '203.0.113.20',
            'account' => 'probe@example.test',
            'route' => '/api/v1/admin/users',
            'method' => 'GET',
            'status_code' => 403,
            'occurred_at' => $baseTs + 200 + $i * 4,
        ]);
    }
    $risks[] = $res2['risk'];
    $incidents[] = $res2['incident'];

    // Trigger KLY-RT-003 (3 admin auth failures -> critical incident).
    $rt3 = new ShieldRuntime(['application_id' => 'app_php_samples', 'hmac_key' => TEST_HMAC_KEY]);
    $res3 = null;
    for ($i = 0; $i < 3; $i++) {
        $res3 = $rt3->recordAdminAuthFailure([
            'source' => '203.0.113.30',
            'account' => 'root-admin@example.test',
            'route' => '/admin/login',
            'method' => 'POST',
            'status_code' => 401,
            'occurred_at' => $baseTs + 300 + $i * 3,
        ]);
    }
    $risks[] = $res3['risk'];
    $incidents[] = $res3['incident'];

    // Trigger KLY-RT-004 (10 malformed requests -> medium incident).
    $rt4 = new ShieldRuntime(['application_id' => 'app_php_samples', 'hmac_key' => TEST_HMAC_KEY]);
    $res4 = null;
    for ($i = 0; $i < 10; $i++) {
        $res4 = $rt4->recordRequestMalformed([
            'source' => '203.0.113.40',
            'route' => '/api/v1/search',
            'method' => 'POST',
            'status_code' => 400,
            'occurred_at' => $baseTs + 400 + $i * 2,
        ]);
    }
    $risks[] = $res4['risk'];
    $incidents[] = $res4['incident'];

    // Trigger KLY-RT-005 (missing session rotation after auth -> high incident).
    $rt5 = new ShieldRuntime(['application_id' => 'app_php_samples', 'hmac_key' => TEST_HMAC_KEY]);
    $rt5->recordSessionCreated(['source' => '203.0.113.50', 'session' => 'raw-session-unrotated', 'occurred_at' => $baseTs + 500]);
    $rt5->recordLoginSuccess(['source' => '203.0.113.50', 'account' => 'user5@example.test', 'session' => 'raw-session-unrotated', 'occurred_at' => $baseTs + 505]);
    $res5 = $rt5->recordAdminAction(['source' => '203.0.113.50', 'account' => 'user5@example.test', 'session' => 'raw-session-unrotated', 'route' => '/admin/settings', 'method' => 'POST', 'status_code' => 200, 'occurred_at' => $baseTs + 510]);
    $risks[] = $res5['risk'];
    $incidents[] = $res5['incident'];

    // Trigger KLY-RT-006 (30 distinct resource accesses with 200 OK -> critical BOLA incident).
    $rt6 = new ShieldRuntime(['application_id' => 'app_php_samples', 'hmac_key' => TEST_HMAC_KEY]);
    $res6 = null;
    for ($i = 0; $i < 30; $i++) {
        $res6 = $rt6->recordResourceAccess([
            'source' => '203.0.113.60',
            'session' => 'raw-sess-bola',
            'resource_id' => 'student-rec-' . $i,
            'route' => '/api/v1/students/' . $i,
            'method' => 'GET',
            'status_code' => 200,
            'occurred_at' => $baseTs + 600 + $i,
        ]);
    }
    $risks[] = $res6['risk'];
    $incidents[] = $res6['incident'];

    // Trigger KLY-RT-007 (3 rapid POST /pay mutations without idempotency_key -> high race risk incident).
    $rt7 = new ShieldRuntime(['application_id' => 'app_php_samples', 'hmac_key' => TEST_HMAC_KEY]);
    $res7 = null;
    for ($i = 0; $i < 3; $i++) {
        $res7 = $rt7->recordStateMutation([
            'source' => '203.0.113.70',
            'account' => 'user7@example.test',
            'session' => 'raw-sess-race',
            'route' => '/pay/checkout',
            'method' => 'POST',
            'status_code' => 200,
            'occurred_at' => $baseTs + 700 + $i,
        ]);
    }
    $risks[] = $res7['risk'];
    $incidents[] = $res7['incident'];

    $output = [
        'events' => $events,
        'risks' => $risks,
        'incidents' => $incidents,
        'rules' => $runtime->getRules(),
    ];

    echo json_encode($output, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
}

if (in_array('--emit-samples', $argv ?? [], true)) {
    emitSamples();
    exit(0);
}

// =========================================================================
// Pure-PHP Deterministic Test Runner
// =========================================================================

$passed = 0;
$failed = 0;

function assertTrue(bool $condition, string $message): void
{
    if (!$condition) {
        throw new \AssertionError($message);
    }
}

function assertSameValue(mixed $expected, mixed $actual, string $message): void
{
    if ($expected !== $actual) {
        throw new \AssertionError(
            sprintf('%s (expected %s, got %s)', $message, json_encode($expected), json_encode($actual))
        );
    }
}

function assertThrows(string $expectedClass, callable $fn, string $message): void
{
    try {
        $fn();
    } catch (\Throwable $e) {
        if ($e instanceof $expectedClass) {
            return;
        }
        throw new \AssertionError(
            sprintf('%s (expected %s, caught %s: %s)', $message, $expectedClass, get_class($e), $e->getMessage())
        );
    }
    throw new \AssertionError(sprintf('%s (expected %s, nothing thrown)', $message, $expectedClass));
}

function runTest(string $name, callable $fn): void
{
    global $passed, $failed;
    try {
        $fn();
        $passed++;
        echo "[PASS] {$name}\n";
    } catch (\Throwable $e) {
        $failed++;
        echo "[FAIL] {$name}: {$e->getMessage()}\n";
    }
}

// -------------------------------------------------------------------------
// 1. Normalization & all 12 event types
// -------------------------------------------------------------------------
runTest('normalizes all 12 schema event types via convenience methods', static function (): void {
    $rt = new ShieldRuntime([
        'application_id' => 'app_unit',
        'hmac_key' => TEST_HMAC_KEY,
    ]);

    $calls = [
        'auth.login_success' => $rt->recordLoginSuccess(['source' => '192.0.2.1', 'account' => 'u1', 'status_code' => 200]),
        'auth.login_failure' => $rt->recordLoginFailure(['source' => '192.0.2.1', 'account' => 'u1', 'status_code' => 401]),
        'auth.password_reset' => $rt->recordPasswordReset(['source' => '192.0.2.1', 'account' => 'u1', 'status_code' => 202]),
        'authorization.denied' => $rt->recordAuthorizationDenied(['source' => '192.0.2.1', 'account' => 'u1', 'status_code' => 403]),
        'request.observed' => $rt->recordRequestObserved(['source' => '192.0.2.1', 'route' => '/api/items', 'method' => 'get', 'status_class' => '2xx']),
        'request.malformed' => $rt->recordRequestMalformed(['source' => '192.0.2.1', 'route' => '/api/items', 'method' => 'post', 'status_code' => 400]),
        'session.created' => $rt->recordSessionCreated(['source' => '192.0.2.1', 'session' => 'raw_s_1']),
        'session.rotated' => $rt->recordSessionRotated(['source' => '192.0.2.1', 'session' => 'raw_s_1']),
        'session.invalidated' => $rt->recordSessionInvalidated(['source' => '192.0.2.1', 'session' => 'raw_s_1']),
        'admin.auth_success' => $rt->recordAdminAuthSuccess(['source' => '192.0.2.1', 'account' => 'adm1', 'status_code' => 200]),
        'admin.auth_failure' => $rt->recordAdminAuthFailure(['source' => '192.0.2.1', 'account' => 'adm1', 'status_code' => 401]),
        'admin.action' => $rt->recordAdminAction(['source' => '192.0.2.1', 'account' => 'adm1', 'route' => '/admin/audit', 'method' => 'POST', 'outcome' => 'success']),
    ];

    assertSameValue(12, count($calls), 'All 12 event types must be covered');
    foreach ($calls as $expectedType => $result) {
        $ev = $result['event'];
        assertSameValue('0.1.0', $ev['schema_version'], 'schema_version');
        assertSameValue('1', $ev['event_version'], 'event_version');
        assertSameValue($expectedType, $ev['event_type'], 'event_type');
        assertSameValue('app_unit', $ev['application_id'], 'application_id');
        assertTrue(preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', $ev['occurred_at']) === 1, 'RFC3339 UTC timestamp');
        assertTrue(is_array($ev['features']) && !array_is_list($ev['features']) && count($ev['features']) > 0, 'features must serialize as JSON object');
        foreach ($ev['features'] as $fv) {
            assertTrue($fv === null || is_scalar($fv), 'features values must be scalar or null');
        }
    }
    assertSameValue('GET', $calls['request.observed']['event']['method'], 'HTTP method uppercased');
    assertSameValue('4xx', $calls['auth.login_failure']['event']['status_class'], 'status_code mapped to status_class');
});

// -------------------------------------------------------------------------
// 2. Privacy redaction & HMAC-SHA256 pseudonymization
// -------------------------------------------------------------------------
runTest('redacts prohibited secrets, headers, cookies, bodies, and query tokens', static function (): void {
    $rt = new ShieldRuntime([
        'application_id' => 'app_privacy',
        'hmac_key' => TEST_HMAC_KEY,
    ]);

    $rawPassword = 'SuperSecretPassword!999';
    $rawApiKey = 'sk_live_998877665544332211';
    $rawBearer = 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456';
    $rawCookie = 'PHPSESSID=rawphpsession987654321';
    $rawPem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtoken\n-----END RSA PRIVATE KEY-----";
    $rawBody = '{"user":"alice","password":"SuperSecretPassword!999"}';
    $rawIp = '198.51.100.222';
    $rawEmail = 'alice.secret@example.com';
    $rawSession = 'raw-session-token-xyz-999';

    $result = $rt->recordLoginFailure([
        'source' => $rawIp,
        'account' => $rawEmail,
        'session' => $rawSession,
        'route' => '/auth/login?token=leak_in_query_123&email=alice@example.com#frag',
        'method' => 'POST',
        'status_code' => 401,
        'password' => $rawPassword,
        'authorization' => $rawBearer,
        'cookie' => $rawCookie,
        'request_body' => $rawBody,
        'features' => [
            'password' => $rawPassword,
            'api_key' => $rawApiKey,
            'authorization' => $rawBearer,
            'cookie' => $rawCookie,
            'session_token' => $rawSession,
            'private_key' => $rawPem,
            'request_body' => $rawBody,
            'benign_field_with_bearer' => $rawBearer,
            'benign_field_with_pem' => $rawPem,
            'benign_field_with_sk' => $rawApiKey,
            'nested_disallowed' => ['a' => 'b'],
            'safe_reason_code' => 'bad_password_hash',
            'credential_material_present' => false,
        ],
        'metadata' => [
            'environment' => 'staging',
            'authorization' => $rawBearer,
            'nested' => [
                'safe_flag' => true,
                'cookie' => $rawCookie,
                'secret_key' => $rawApiKey,
            ],
        ],
    ]);

    $event = $result['event'];
    $serialized = json_encode($event, JSON_THROW_ON_ERROR);

    foreach ([
        $rawPassword,
        $rawApiKey,
        $rawBearer,
        $rawCookie,
        'BEGIN RSA PRIVATE KEY',
        $rawBody,
        $rawIp,
        $rawEmail,
        $rawSession,
        'leak_in_query_123',
        'frag',
    ] as $forbidden) {
        assertTrue(!str_contains($serialized, $forbidden), "Serialized event must never contain raw secret/PII: {$forbidden}");
    }

    assertSameValue('/auth/login', $event['route'], 'Route query string and fragment stripped');
    assertTrue(preg_match('/^src_[0-9a-f]{24}$/', (string) $event['source_key']) === 1, 'source_key HMAC format');
    assertTrue(preg_match('/^acct_[0-9a-f]{24}$/', (string) $event['account_key']) === 1, 'account_key HMAC format');
    assertTrue(preg_match('/^sess_[0-9a-f]{24}$/', (string) $event['session_key']) === 1, 'session_key HMAC format');
    assertSameValue('bad_password_hash', $event['features']['safe_reason_code'] ?? null, 'Safe scalar feature preserved');
    assertSameValue(false, $event['features']['credential_material_present'] ?? null, 'Safe boolean indicator preserved');
    assertTrue(($event['features']['redacted_fields_count'] ?? 0) > 0, 'Redacted fields counter recorded');
    assertSameValue('staging', $event['metadata']['environment'] ?? null, 'Safe metadata preserved');
    assertSameValue(true, $event['metadata']['nested']['safe_flag'] ?? null, 'Safe nested metadata preserved');
});

runTest('HMAC pseudonymization is deterministic, domain-separated, and fails closed on short keys', static function (): void {
    assertThrows(ShieldException::class, static fn () => new PrivacyRedactor(''), 'Empty HMAC key must fail closed');
    assertThrows(ShieldException::class, static fn () => new PrivacyRedactor('short-key'), 'Short HMAC key must fail closed');

    $r1 = new PrivacyRedactor(TEST_HMAC_KEY);
    $r2 = new PrivacyRedactor(TEST_HMAC_KEY);
    $rOther = new PrivacyRedactor('different-secret-hmac-key-for-testing-32b');

    assertSameValue($r1->pseudonymizeSource('198.51.100.1'), $r2->pseudonymizeSource('198.51.100.1'), 'Deterministic across instances');
    assertTrue($r1->pseudonymizeSource('same-id') !== $rOther->pseudonymizeSource('same-id'), 'Key-dependent output');

    $srcHash = substr((string) $r1->pseudonymizeSource('same-id'), 4);
    $acctHash = substr((string) $r1->pseudonymizeAccount('same-id'), 5);
    $sessHash = substr((string) $r1->pseudonymizeSession('same-id'), 5);
    assertTrue($srcHash !== $acctHash && $acctHash !== $sessHash && $srcHash !== $sessHash, 'Domain separation across identity types');
});

// -------------------------------------------------------------------------
// 3. Fail-closed input and rule validation
// -------------------------------------------------------------------------
runTest('fails closed on invalid event inputs and malformed rules', static function (): void {
    $rt = new ShieldRuntime(['application_id' => 'app_fail', 'hmac_key' => TEST_HMAC_KEY]);

    assertThrows(InvalidEventException::class, static fn () => $rt->record('unknown.event'), 'Invalid event_type rejected');
    assertThrows(InvalidEventException::class, static fn () => $rt->recordRequestObserved(['status_class' => '6xx']), 'Invalid status_class rejected');
    assertThrows(InvalidEventException::class, static fn () => $rt->recordRequestObserved(['status_code' => 999]), 'Invalid status_code rejected');
    assertThrows(InvalidEventException::class, static fn () => $rt->recordRequestObserved(['outcome' => 'maybe']), 'Invalid outcome rejected');
    assertThrows(InvalidEventException::class, static fn () => $rt->recordRequestObserved(['occurred_at' => 'not-a-timestamp']), 'Invalid timestamp rejected');

    $loader = new RuleLoader();
    assertThrows(InvalidRuleException::class, static fn () => $loader->loadFile('/nonexistent/klyvex/rules.json'), 'Missing rule file fails closed');

    $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'klyvex_php_rule_test_' . bin2hex(random_bytes(6));
    mkdir($tmpDir, 0700, true);
    $badJsonPath = $tmpDir . DIRECTORY_SEPARATOR . 'bad.json';
    file_put_contents($badJsonPath, '{not-json');
    try {
        assertThrows(InvalidRuleException::class, static fn () => $loader->loadFile($badJsonPath), 'Malformed JSON fails closed');
    } finally {
        @unlink($badJsonPath);
        @rmdir($tmpDir);
    }

    $validRules = $loader->loadFile(RuleLoader::defaultRulesPath());
    $badIdRule = $validRules[0];
    $badIdRule['id'] = 'BAD-RULE-ID';
    assertThrows(InvalidRuleException::class, static fn () => $loader->loadFromArray([$badIdRule]), 'Invalid rule id format rejected');

    $negThreshold = $validRules[0];
    $negThreshold['conditions']['threshold'] = -1;
    assertThrows(InvalidRuleException::class, static fn () => $loader->loadFromArray([$negThreshold]), 'Negative threshold rejected');

    $zeroWindow = $validRules[0];
    $zeroWindow['conditions']['window_seconds'] = 0;
    assertThrows(InvalidRuleException::class, static fn () => $loader->loadFromArray([$zeroWindow]), 'Zero window_seconds rejected');

    $extraProp = $validRules[0];
    $extraProp['unknown_field'] = 'nope';
    assertThrows(InvalidRuleException::class, static fn () => $loader->loadFromArray([$extraProp]), 'additionalProperties: false enforced on rules');

    assertThrows(InvalidRuleException::class, static fn () => $loader->loadFromArray([$validRules[0], $validRules[0]]), 'Duplicate rule IDs rejected');
    assertThrows(InvalidRuleException::class, static fn () => $loader->applyTuning($validRules, ['KLY-RT-001' => ['threshold' => 0]]), 'Invalid tuning rejected');
});

// -------------------------------------------------------------------------
// 4. All 5 Runtime Rules (KLY-RT-001 .. KLY-RT-005)
// -------------------------------------------------------------------------
runTest('KLY-RT-001 detects auth brute force and updates existing open incident without double-counting', static function (): void {
    $rt = new ShieldRuntime(['application_id' => 'app_rt1', 'hmac_key' => TEST_HMAC_KEY]);
    $t0 = 1791032400;

    for ($i = 0; $i < 4; $i++) {
        $res = $rt->recordLoginFailure(['source' => '198.51.100.5', 'account' => 'bob', 'occurred_at' => $t0 + $i * 10]);
        assertSameValue(0, $res['risk']['score'], 'Below threshold has score 0');
        assertSameValue('informational', $res['risk']['band'], 'Below threshold is informational');
        assertSameValue(null, $res['incident'], 'Below threshold creates no incident');
    }

    $res5 = $rt->recordLoginFailure(['source' => '198.51.100.5', 'account' => 'bob', 'occurred_at' => $t0 + 40]);
    assertTrue($res5['incident'] !== null, '5th failure triggers incident');
    assertSameValue(35, $res5['incident']['risk']['score'], 'KLY-RT-001 score is 35');
    assertSameValue('high', $res5['incident']['risk']['band'], 'KLY-RT-001 band is high');
    assertSameValue(['KLY-RT-001'], $res5['incident']['rule_ids'], 'rule_ids contains KLY-RT-001');
    assertSameValue('authentication_abuse', $res5['incident']['classification'], 'classification');
    assertSameValue(5, count($res5['incident']['evidence_refs']), '5 unique evidence refs');

    $res6 = $rt->recordLoginFailure(['source' => '198.51.100.5', 'account' => 'bob', 'occurred_at' => $t0 + 50]);
    assertSameValue($res5['incident']['incident_id'], $res6['incident']['incident_id'], '6th failure updates same open incident');
    assertSameValue(35, $res6['incident']['risk']['score'], 'Risk score is not double-counted for same rule');
    assertSameValue(6, count($res6['incident']['evidence_refs']), '6 unique evidence refs after update');
    assertSameValue(2, count($res6['incident']['timeline']), 'Timeline has 2 entries');
    assertSameValue(1, count($rt->getIncidents()), 'Only 1 open incident exists');
});

runTest('KLY-RT-002 detects repeated authorization denials', static function (): void {
    $rt = new ShieldRuntime(['application_id' => 'app_rt2', 'hmac_key' => TEST_HMAC_KEY]);
    $t0 = 1791032400;
    $last = null;
    for ($i = 0; $i < 5; $i++) {
        $last = $rt->recordAuthorizationDenied(['account' => 'lowpriv', 'source' => '198.51.100.6', 'route' => '/admin/export', 'occurred_at' => $t0 + $i * 5]);
    }
    assertTrue($last['incident'] !== null, '5 authorization denials create incident');
    assertSameValue(['KLY-RT-002'], $last['incident']['rule_ids'], 'KLY-RT-002 matched');
    assertSameValue(25, $last['incident']['risk']['score'], 'KLY-RT-002 score is 25');
    assertSameValue('medium', $last['incident']['risk']['band'], 'KLY-RT-002 band is medium');
});

runTest('KLY-RT-003 detects admin auth failure burst with critical band', static function (): void {
    $rt = new ShieldRuntime(['application_id' => 'app_rt3', 'hmac_key' => TEST_HMAC_KEY]);
    $t0 = 1791032400;
    $last = null;
    for ($i = 0; $i < 3; $i++) {
        $last = $rt->recordAdminAuthFailure(['source' => '198.51.100.7', 'account' => 'superadmin', 'route' => '/admin/login', 'occurred_at' => $t0 + $i * 5]);
    }
    assertTrue($last['incident'] !== null, '3 admin auth failures create incident');
    assertSameValue(['KLY-RT-003'], $last['incident']['rule_ids'], 'KLY-RT-003 matched');
    assertSameValue(60, $last['incident']['risk']['score'], 'KLY-RT-003 score is 60');
    assertSameValue('critical', $last['incident']['risk']['band'], 'KLY-RT-003 band is critical');
});

runTest('KLY-RT-004 detects malformed request burst', static function (): void {
    $rt = new ShieldRuntime(['application_id' => 'app_rt4', 'hmac_key' => TEST_HMAC_KEY]);
    $t0 = 1791032400;
    $last = null;
    for ($i = 0; $i < 10; $i++) {
        $last = $rt->recordRequestMalformed(['source' => '198.51.100.8', 'route' => '/api/submit', 'status_code' => 400, 'occurred_at' => $t0 + $i * 2]);
    }
    assertTrue($last['incident'] !== null, '10 malformed requests create incident');
    assertSameValue(['KLY-RT-004'], $last['incident']['rule_ids'], 'KLY-RT-004 matched');
    assertSameValue(20, $last['incident']['risk']['score'], 'KLY-RT-004 score is 20');
    assertSameValue('medium', $last['incident']['risk']['band'], 'KLY-RT-004 band is medium');
});

runTest('KLY-RT-005 detects missing session rotation and rapid invalidations while passing rotated sessions', static function (): void {
    $rt = new ShieldRuntime(['application_id' => 'app_rt5', 'hmac_key' => TEST_HMAC_KEY]);
    $t0 = 1791032400;

    // Safe flow: session created -> login -> rotated -> admin action => no incident.
    $rt->recordSessionCreated(['source' => '198.51.100.9', 'session' => 'sess-good', 'occurred_at' => $t0]);
    $rt->recordLoginSuccess(['source' => '198.51.100.9', 'account' => 'u_ok', 'session' => 'sess-good', 'occurred_at' => $t0 + 2]);
    $rt->recordSessionRotated(['source' => '198.51.100.9', 'account' => 'u_ok', 'session' => 'sess-good', 'occurred_at' => $t0 + 3]);
    $safeRes = $rt->recordAdminAction(['source' => '198.51.100.9', 'account' => 'u_ok', 'session' => 'sess-good', 'occurred_at' => $t0 + 5]);
    assertSameValue(null, $safeRes['incident'], 'Properly rotated session must not trigger KLY-RT-005');

    // Vulnerable flow A: unrotated pre-existing session reused for admin action.
    $rt->recordSessionCreated(['source' => '198.51.100.10', 'session' => 'sess-bad-1', 'occurred_at' => $t0 + 10]);
    $rt->recordLoginSuccess(['source' => '198.51.100.10', 'account' => 'u_bad', 'session' => 'sess-bad-1', 'occurred_at' => $t0 + 12]);
    $badRes = $rt->recordAdminAction(['source' => '198.51.100.10', 'account' => 'u_bad', 'session' => 'sess-bad-1', 'occurred_at' => $t0 + 15]);
    assertTrue($badRes['incident'] !== null, 'Unrotated session triggers KLY-RT-005');
    assertSameValue(['KLY-RT-005'], $badRes['incident']['rule_ids'], 'KLY-RT-005 matched for missing rotation');
    assertSameValue('missing_session_rotation', $badRes['incident']['metadata']['trigger_mode'], 'trigger_mode recorded');

    // Vulnerable flow B: explicit session_rotated = false on login success.
    $explicitRes = $rt->recordLoginSuccess([
        'source' => '198.51.100.11',
        'account' => 'u_bad2',
        'session' => 'sess-bad-2',
        'features' => ['session_rotated' => false],
        'occurred_at' => $t0 + 20,
    ]);
    assertTrue($explicitRes['incident'] !== null, 'Explicit session_rotated=false triggers KLY-RT-005');

    // Vulnerable flow C: rapid session invalidation burst (3 events).
    $invRes = null;
    for ($i = 0; $i < 3; $i++) {
        $invRes = $rt->recordSessionInvalidated([
            'source' => '198.51.100.12',
            'account' => 'u_inv',
            'session' => 'sess-inv-' . $i,
            'occurred_at' => $t0 + 30 + $i * 2,
        ]);
    }
    assertTrue($invRes['incident'] !== null, 'Rapid session invalidation burst triggers KLY-RT-005');
    assertSameValue('rapid_invalidation', $invRes['incident']['metadata']['trigger_mode'], 'rapid_invalidation trigger_mode');
});

runTest('KLY-RT-006 detects BOLA distinct resource enumeration while passing repeated access to same resource', static function (): void {
    $rt = new ShieldRuntime(['application_id' => 'app_bola', 'hmac_key' => TEST_HMAC_KEY]);
    $t0 = 1791032400;

    // Safe: accessing the same resource 35 times must not trigger BOLA enumeration.
    for ($i = 0; $i < 35; $i++) {
        $safe = $rt->recordResourceAccess([
            'source' => '198.51.100.61',
            'session' => 'sess-same-res',
            'resource_id' => 'passport-0001',
            'route' => '/api/passports/1',
            'method' => 'GET',
            'status_code' => 200,
            'occurred_at' => $t0 + $i,
        ]);
        assertSameValue(null, $safe['incident'], 'Repeated reads of the same resource must not trigger KLY-RT-006');
        assertTrue(!str_contains((string) json_encode($safe), 'passport-0001'), 'Raw resource_id must be pseudonymized');
    }

    // Attack: 30 distinct resource IDs within 60s -> critical KLY-RT-006 incident.
    $res = null;
    for ($i = 0; $i < 30; $i++) {
        $res = $rt->recordResourceAccess([
            'source' => '203.0.113.61',
            'session' => 'sess-scraper',
            'resource_id' => 'passport-' . $i,
            'route' => '/api/passports/' . $i,
            'method' => 'GET',
            'status_code' => 200,
            'occurred_at' => $t0 + 100 + $i,
        ]);
    }
    assertTrue($res['incident'] !== null, '30 distinct resource accesses trigger KLY-RT-006');
    assertSameValue(['KLY-RT-006'], $res['incident']['rule_ids'], 'KLY-RT-006 rule id');
    assertSameValue('critical', $res['risk']['band'], 'KLY-RT-006 triggers critical risk');
    assertSameValue('distinct_target_threshold', $res['incident']['metadata']['trigger_mode'], 'distinct_target_threshold mode');
});

runTest('KLY-RT-007 detects missing-idempotency mutation bursts while passing idempotent requests', static function (): void {
    $rt = new ShieldRuntime(['application_id' => 'app_race', 'hmac_key' => TEST_HMAC_KEY]);
    $t0 = 1791032400;

    // Safe: requests carrying idempotency_key must not trigger KLY-RT-007 and must not leak raw key.
    for ($i = 0; $i < 5; $i++) {
        $safe = $rt->recordStateMutation([
            'source' => '198.51.100.71',
            'session' => 'sess-idem-ok',
            'route' => '/pay/charge',
            'method' => 'POST',
            'idempotency_key' => 'idem-secret-token-' . $i,
            'occurred_at' => $t0 + $i,
        ]);
        assertSameValue(null, $safe['incident'], 'Idempotent payments must not trigger KLY-RT-007');
        assertTrue(!str_contains((string) json_encode($safe), 'idem-secret-token-'), 'Raw idempotency_key must never persist');
    }

    // Attack: 3 rapid POST /pay requests without idempotency_key within 10s.
    $res = null;
    for ($i = 0; $i < 3; $i++) {
        $res = $rt->recordStateMutation([
            'source' => '203.0.113.71',
            'session' => 'sess-race-burst',
            'route' => '/pay/charge',
            'method' => 'POST',
            'occurred_at' => $t0 + 20 + $i,
        ]);
    }
    assertTrue($res['incident'] !== null, 'Burst mutations without idempotency_key trigger KLY-RT-007');
    assertSameValue(['KLY-RT-007'], $res['incident']['rule_ids'], 'KLY-RT-007 rule id');
    assertSameValue('high', $res['risk']['band'], 'KLY-RT-007 triggers high risk');
});

// -------------------------------------------------------------------------
// 5. Sliding-window expiry & bounded memory eviction
// -------------------------------------------------------------------------
runTest('correlation window expires stale events and prevents false positives', static function (): void {
    $rt = new ShieldRuntime([
        'application_id' => 'app_win',
        'hmac_key' => TEST_HMAC_KEY,
        'rule_tuning' => [
            'KLY-RT-001' => ['threshold' => 5, 'window_seconds' => 60],
        ],
    ]);
    $t0 = 1791032400;

    for ($i = 0; $i < 4; $i++) {
        $rt->recordLoginFailure(['source' => '198.51.100.55', 'occurred_at' => $t0 + $i * 5]);
    }
    // 5th failure arrives 120s later (> 60s window) -> all prior 4 expired.
    $afterExpiry = $rt->recordLoginFailure(['source' => '198.51.100.55', 'occurred_at' => $t0 + 120]);
    assertSameValue(null, $afterExpiry['incident'], 'Expired events outside sliding window must not trigger incident');
    assertSameValue(0, $afterExpiry['risk']['score'], 'Score remains 0 after window expiry');
});

runTest('bounded memory eviction strictly enforces key, bucket, and session caps', static function (): void {
    $rt = new ShieldRuntime([
        'application_id' => 'app_bound',
        'hmac_key' => TEST_HMAC_KEY,
        'max_keys_per_rule' => 5,
        'max_events_per_bucket' => 4,
        'max_tracked_sessions' => 5,
    ]);
    $t0 = 1791032400;

    // Spray 25 distinct source keys to trigger key eviction.
    for ($i = 0; $i < 25; $i++) {
        $rt->recordLoginFailure(['source' => "198.51.100.{$i}", 'occurred_at' => $t0 + $i]);
    }
    // Push 12 events into a single bucket to trigger per-bucket cap.
    for ($i = 0; $i < 12; $i++) {
        $rt->recordLoginFailure(['source' => '203.0.113.200', 'occurred_at' => $t0 + 30 + $i]);
    }
    // Track 15 distinct sessions to trigger session LRU eviction.
    for ($i = 0; $i < 15; $i++) {
        $rt->recordSessionCreated(['session' => "sess-cap-{$i}", 'occurred_at' => $t0 + 50 + $i]);
    }

    $stats = $rt->getCorrelationStats();
    assertTrue(($stats['tracked_keys_by_rule']['KLY-RT-001'] ?? 0) <= 5, 'Tracked keys per rule bounded to 5');
    assertTrue($stats['total_tracked_events'] <= 20, 'Tracked events bounded by max_keys * max_events_per_bucket');
    assertTrue($stats['tracked_sessions'] <= 5, 'Tracked sessions bounded to 5');
});

// -------------------------------------------------------------------------
// 6. Incident lifecycle status transitions
// -------------------------------------------------------------------------
runTest('incident status transitions update timeline and closed incidents do not absorb new bursts', static function (): void {
    $rt = new ShieldRuntime([
        'application_id' => 'app_life',
        'hmac_key' => TEST_HMAC_KEY,
        'rule_tuning' => ['KLY-RT-003' => ['threshold' => 2, 'window_seconds' => 60]],
    ]);
    $t0 = 1791032400;

    $rt->recordAdminAuthFailure(['source' => '203.0.113.77', 'occurred_at' => $t0]);
    $res = $rt->recordAdminAuthFailure(['source' => '203.0.113.77', 'occurred_at' => $t0 + 2]);
    $incId = $res['incident']['incident_id'];

    $closed = $rt->updateIncidentStatus($incId, 'closed', 'Mitigated via firewall rule.', '2026-10-03T13:02:00Z');
    assertSameValue('closed', $closed['status'], 'Status transitioned to closed');
    assertSameValue('incident.status_changed', $closed['timeline'][count($closed['timeline']) - 1]['type'], 'Status change recorded in timeline');

    assertThrows(ShieldException::class, static fn () => $rt->updateIncidentStatus($incId, 'invalid_status'), 'Invalid status fails closed');

    // New burst after closing opens a fresh incident.
    $resNew = $rt->recordAdminAuthFailure(['source' => '203.0.113.77', 'occurred_at' => $t0 + 5]);
    assertTrue($resNew['incident']['incident_id'] !== $incId, 'Closed incident must not be reopened silently; creates new incident');
    assertSameValue(2, count($rt->getIncidents()), 'Two incidents recorded');
});

// -------------------------------------------------------------------------
// 7. InMemory & JsonFile Storage Adapters
// -------------------------------------------------------------------------
runTest('InMemoryStorageAdapter enforces bounded retention and filters accurately', static function (): void {
    $storage = new InMemoryStorageAdapter(maxEvents: 5, maxIncidents: 2);
    $rt = new ShieldRuntime([
        'application_id' => 'app_mem',
        'hmac_key' => TEST_HMAC_KEY,
        'storage' => $storage,
        'rule_tuning' => ['KLY-RT-003' => ['threshold' => 1, 'window_seconds' => 60]],
    ]);

    for ($i = 0; $i < 8; $i++) {
        $rt->recordAdminAuthFailure(['source' => "198.51.100.{$i}", 'occurred_at' => 1791032400 + $i]);
    }
    assertSameValue(5, count($rt->getEvents([], 100)), 'InMemoryStorageAdapter caps events at 5');
    assertSameValue(2, count($rt->getIncidents([], 100)), 'InMemoryStorageAdapter caps incidents at 2');
});

runTest('JsonFileStorageAdapter persists atomically, bounds retention, and fails closed on unsafe/corrupted files', static function (): void {
    $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'klyvex_php_store_' . bin2hex(random_bytes(6));
    mkdir($tmpDir, 0700, true);
    $storePath = $tmpDir . DIRECTORY_SEPARATOR . 'shield_state.json';

    try {
        // Unsafe paths fail closed.
        assertThrows(StorageException::class, static fn () => new JsonFileStorageAdapter($tmpDir . '/../escape.json'), 'Path traversal rejected');
        assertThrows(StorageException::class, static fn () => new JsonFileStorageAdapter($tmpDir . '/store.txt'), 'Non-.json extension rejected');
        assertThrows(StorageException::class, static fn () => new JsonFileStorageAdapter(''), 'Empty path rejected');

        $storage = new JsonFileStorageAdapter($storePath, maxEvents: 6, maxIncidents: 3);
        $rt = new ShieldRuntime([
            'application_id' => 'app_json',
            'hmac_key' => TEST_HMAC_KEY,
            'storage' => $storage,
            'rule_tuning' => ['KLY-RT-003' => ['threshold' => 2, 'window_seconds' => 300]],
        ]);

        $t0 = 1791032400;
        for ($i = 0; $i < 8; $i++) {
            $rt->recordAdminAuthFailure(['source' => '198.51.100.99', 'account' => 'admin', 'occurred_at' => $t0 + $i]);
        }

        // Verify no leftover temp files exist after atomic writes.
        $files = scandir($tmpDir);
        assertTrue($files !== false, 'Temp dir readable');
        $nonDotFiles = array_values(array_diff($files, ['.', '..']));
        assertSameValue(['shield_state.json'], $nonDotFiles, 'Atomic write leaves no temp files behind');

        // Reload from disk using a fresh adapter instance.
        $reloaded = new JsonFileStorageAdapter($storePath, maxEvents: 6, maxIncidents: 3);
        assertSameValue(6, count($reloaded->getEvents([], 100)), 'Reloaded events respect maxEvents=6');
        assertSameValue(1, count($reloaded->getIncidents([], 100)), 'Reloaded incident persisted cleanly');

        // Verify raw IP/account never persisted to JSON file.
        $rawDisk = file_get_contents($storePath);
        assertTrue(is_string($rawDisk) && !str_contains($rawDisk, '198.51.100.99'), 'Raw IP not persisted on disk');

        // Corrupted JSON fails closed instead of silently overwriting.
        $corruptPath = $tmpDir . DIRECTORY_SEPARATOR . 'corrupt.json';
        file_put_contents($corruptPath, '{corrupted json');
        assertThrows(StorageException::class, static fn () => new JsonFileStorageAdapter($corruptPath), 'Corrupted JSON fails closed');
        @unlink($corruptPath);
    } finally {
        @unlink($storePath);
        @rmdir($tmpDir);
    }
});

runTest('UpdateClient validates HTTPS, compares SemVer, checks manifest, and falls back to Packagist', static function (): void {
    assertSameValue(1, UpdateClient::compareSemver('0.2.0', '0.1.0'), '0.2.0 > 0.1.0');
    assertSameValue(0, UpdateClient::compareSemver('v0.1.0', '0.1.0'), 'v0.1.0 == 0.1.0');
    assertSameValue(1, UpdateClient::compareSemver('0.1.0', '0.1.0-rc.1'), 'release > prerelease');
    assertThrows(ShieldException::class, static fn () => UpdateClient::parseSemver('0.1.0; rm -rf /'), 'Rejects injection in SemVer');
    assertThrows(ShieldException::class, static fn () => UpdateClient::validateEndpointUrl('http://example.com/manifest.json'), 'Rejects plain HTTP');
    assertThrows(ShieldException::class, static fn () => UpdateClient::validateEndpointUrl('https://u:p@example.com/manifest.json'), 'Rejects embedded credentials');

    $manifestClient = new UpdateClient([
        'current_version' => '0.1.0',
        'endpoint' => 'https://updates.example.test/manifest.json',
        'fetcher' => static fn (string $url): array => [
            'schema_version' => '0.1.0',
            'release_tag' => 'v0.2.0',
            'release_notes_url' => 'https://github.com/Klyvex-Studios/klyvexsecurity/releases/tag/v0.2.0',
            'packages' => [
                'composer' => ['name' => UpdateClient::PACKAGE_NAME, 'version' => '0.2.0'],
            ],
            'intelligence' => [
                'version' => '2026.12.20.1',
                'sha256' => str_repeat('b', 64),
                'advisory_count' => 11,
            ],
        ],
    ]);
    $check = $manifestClient->checkUpdate();
    assertSameValue('update_available', $check['status'], 'Detects newer version in manifest');
    assertSameValue('manifest', $check['source'], 'Reports manifest source');
    assertSameValue('composer require klyvex-studios/klyvex-security:^0.2.0', $check['update_command'], 'Builds safe Composer command');

    $dry = $manifestClient->applyUpdate(dryRun: true);
    assertSameValue(false, $dry['applied'], 'Dry-run does not execute');
    assertSameValue('composer require klyvex-studios/klyvex-security:^0.2.0', $dry['command'], 'Dry-run returns exact command');

    $fallbackClient = new UpdateClient([
        'current_version' => '0.1.0',
        'endpoint' => 'https://updates.example.test/manifest.json',
        'fallback_endpoint' => 'https://repo.packagist.org/p2/klyvex-studios/klyvex-security.json',
        'fetcher' => static function (string $url): array {
            if (str_contains($url, 'manifest.json')) {
                throw new ShieldException('Primary endpoint unavailable');
            }
            return [
                'packages' => [
                    UpdateClient::PACKAGE_NAME => [
                        ['version' => 'v0.1.0'],
                        ['version' => 'v0.1.5'],
                    ],
                ],
            ];
        },
    ]);
    $fb = $fallbackClient->checkUpdate();
    assertSameValue('update_available', $fb['status'], 'Fallback detects newer Packagist version');
    assertSameValue('packagist', $fb['source'], 'Fallback reports packagist source');
    assertSameValue('0.1.5', $fb['latest_version'], 'Picks highest SemVer from Packagist v2 response');
});

echo sprintf("\nPHP Shield Runtime Tests: %d passed, %d failed.\n", $passed, $failed);
exit($failed > 0 ? 1 : 0);
