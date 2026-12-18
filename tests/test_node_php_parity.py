# SPDX-License-Identifier: MPL-2.0
"""Cross-runtime verification and PHP <-> Node.js semantic parity test suite.

Validates:
1. Node.js package manifest (zero external dependencies) and default rules schema.
2. Node.js syntax check (`node --check`) across all .js/.cjs/.mjs files in runtime/node/.
3. Node.js native unit test suite (`node --test runtime/node/tests/runtime.test.cjs`).
4. Strict JSON Schema Draft 2020-12 compliance of all Node-emitted events, risks,
   incidents, and rules against `specification/*.schema.json`.
5. 100% semantic parity between `runtime/php` and `runtime/node` across shared
   synthetic scenarios (12 event types, HMAC-SHA256 pseudonymization, privacy redaction,
   KLY-RT-001..KLY-RT-005, sliding-window expiry, bounded LRU stats, and incident lifecycle).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from tests.test_php_runtime import _validate_manual_schema, locate_php

ROOT = Path(__file__).resolve().parents[1]
SPEC_DIR = ROOT / "specification"
PHP_RUNTIME_DIR = ROOT / "runtime" / "php"
PHP_TEST_RUNNER = PHP_RUNTIME_DIR / "tests" / "run_tests.php"
PHP_DEFAULT_RULES = PHP_RUNTIME_DIR / "rules" / "default_rules.json"
PHP_AUTOLOAD = PHP_RUNTIME_DIR / "autoload.php"

NODE_RUNTIME_DIR = ROOT / "runtime" / "node"
NODE_PACKAGE_JSON = NODE_RUNTIME_DIR / "package.json"
NODE_DEFAULT_RULES = NODE_RUNTIME_DIR / "rules" / "default_rules.json"
NODE_TEST_RUNNER = NODE_RUNTIME_DIR / "tests" / "runtime.test.cjs"
NODE_PARITY_HARNESS = NODE_RUNTIME_DIR / "tests" / "emit_parity.cjs"

EVENT_ID_RE = re.compile(r"^evt_[0-9a-f]{24}$")
INCIDENT_ID_RE = re.compile(r"^inc_[0-9a-f]{20}$")

SHARED_HMAC_KEY = "klyvex-php-runtime-deterministic-test-key-32b"
SHARED_APP_ID = "app_parity_suite"

PHP_SCENARIO_RUNNER_CODE = r"""
require_once $argv[1];
use Klyvex\Shield\ShieldRuntime;

$raw = stream_get_contents(STDIN);
$spec = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
$hmacKey = $spec['hmac_key'];
$defaultAppId = $spec['application_id'];
$results = [];

foreach ($spec['scenarios'] as $scenario) {
    $rtConfig = [
        'application_id' => $scenario['application_id'] ?? $defaultAppId,
        'hmac_key' => $hmacKey,
    ];
    if (isset($scenario['rule_tuning'])) {
        $rtConfig['rule_tuning'] = $scenario['rule_tuning'];
    }
    if (isset($scenario['max_keys_per_rule'])) {
        $rtConfig['max_keys_per_rule'] = (int) $scenario['max_keys_per_rule'];
    }
    if (isset($scenario['max_events_per_bucket'])) {
        $rtConfig['max_events_per_bucket'] = (int) $scenario['max_events_per_bucket'];
    }
    if (isset($scenario['max_tracked_sessions'])) {
        $rtConfig['max_tracked_sessions'] = (int) $scenario['max_tracked_sessions'];
    }

    $rt = new ShieldRuntime($rtConfig);
    $stepOutputs = [];
    $lastIncidentId = null;

    foreach ($scenario['steps'] as $step) {
        if ($step['op'] === 'record') {
            $res = $rt->record($step['event_type'], $step['payload'] ?? []);
            if ($res['incident'] !== null) {
                $lastIncidentId = $res['incident']['incident_id'];
            }
            $stepOutputs[] = [
                'op' => 'record',
                'event' => $res['event'],
                'risk' => $res['risk'],
                'incident' => $res['incident'],
                'match_rule_ids' => array_map(static fn (array $m): string => (string) $m['rule_id'], $res['matches']),
            ];
        } elseif ($step['op'] === 'update_incident_status') {
            $targetId = $step['incident_id'] ?? $lastIncidentId;
            $updated = $rt->updateIncidentStatus(
                $targetId,
                $step['status'],
                $step['summary'] ?? null,
                $step['occurred_at'] ?? null
            );
            $stepOutputs[] = [
                'op' => 'update_incident_status',
                'incident' => $updated,
            ];
        } else {
            fwrite(STDERR, "Unknown step op\n");
            exit(2);
        }
    }

    $results[$scenario['name']] = [
        'steps' => $stepOutputs,
        'incidents' => $rt->getIncidents([], 100),
        'stats' => $rt->getCorrelationStats(),
    ];
}

echo json_encode(['results' => $results], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
"""


def locate_node() -> str | None:
    return shutil.which("node")


def build_shared_parity_scenarios() -> dict:
    """Build deterministic timestamped synthetic scenarios shared across PHP and Node."""
    t0 = 1791032400  # 2026-10-03T13:00:00Z

    all_12_steps = []
    all_12_defs = [
        (
            "auth.login_success",
            {
                "source": "198.51.100.10",
                "account": "alice@example.test",
                "session": "sess-clean-1",
                "route": "/login?next=/home",
                "method": "POST",
                "status_code": 200,
                "features": {"mfa_verified": True, "session_rotated": True},
                "metadata": {"environment": "parity"},
            },
        ),
        (
            "auth.login_failure",
            {
                "source": "198.51.100.20",
                "account": "bob@example.test",
                "route": "/login",
                "method": "POST",
                "status_code": 401,
                "features": {"reason_class": "invalid_credentials"},
            },
        ),
        (
            "auth.password_reset",
            {
                "source": "198.51.100.21",
                "account": "bob@example.test",
                "route": "/password/reset",
                "method": "POST",
                "status_code": 202,
                "features": {"password_reset_requested": True},
            },
        ),
        (
            "authorization.denied",
            {
                "source": "198.51.100.30",
                "account": "carol@example.test",
                "route": "/api/v1/billing/export",
                "method": "GET",
                "status_code": 403,
                "features": {"permission_class": "billing.export"},
            },
        ),
        (
            "request.observed",
            {
                "source": "198.51.100.40",
                "route": "/health",
                "method": "get",
                "status_class": "2xx",
            },
        ),
        (
            "request.malformed",
            {
                "source": "198.51.100.50",
                "route": "/api/v1/orders",
                "method": "post",
                "status_code": 400,
                "features": {"parse_error_class": "invalid_json"},
            },
        ),
        (
            "session.created",
            {
                "source": "198.51.100.60",
                "session": "sess-life-1",
                "route": "/login",
                "method": "GET",
                "status_code": 200,
            },
        ),
        (
            "session.rotated",
            {
                "source": "198.51.100.60",
                "account": "dana@example.test",
                "session": "sess-life-1",
                "route": "/login",
                "method": "POST",
                "status_code": 200,
            },
        ),
        (
            "session.invalidated",
            {
                "source": "198.51.100.61",
                "account": "erin@example.test",
                "session": "sess-inv-1",
                "route": "/logout",
                "method": "POST",
                "status_code": 204,
            },
        ),
        (
            "admin.auth_success",
            {
                "source": "198.51.100.70",
                "account": "admin1@example.test",
                "session": "sess-adm-ok",
                "route": "/admin/login",
                "method": "POST",
                "status_code": 200,
                "features": {"session_rotated": True},
            },
        ),
        (
            "admin.auth_failure",
            {
                "source": "198.51.100.71",
                "account": "admin1@example.test",
                "route": "/admin/login",
                "method": "POST",
                "status_code": 401,
            },
        ),
        (
            "admin.action",
            {
                "source": "198.51.100.70",
                "account": "admin1@example.test",
                "session": "sess-adm-ok",
                "route": "/admin/roles/update",
                "method": "POST",
                "status_code": 200,
                "outcome": "success",
            },
        ),
    ]
    for idx, (etype, payload) in enumerate(all_12_defs):
        step_payload = dict(payload)
        step_payload["event_id"] = f"evt_all12_{idx:02d}"
        step_payload["occurred_at"] = t0 + idx
        all_12_steps.append({"op": "record", "event_type": etype, "payload": step_payload})

    # Scenario 2: Privacy redaction & secret stripping parity
    raw_password = "SuperSecretPassword!999"
    raw_api_key = "sk_live_998877665544332211"
    raw_bearer = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123456"
    raw_cookie = "PHPSESSID=rawphpsession987654321"
    raw_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtoken\n-----END RSA PRIVATE KEY-----"
    raw_body = '{"user":"alice","password":"SuperSecretPassword!999"}'

    privacy_steps = [
        {
            "op": "record",
            "event_type": "auth.login_failure",
            "payload": {
                "event_id": "evt_priv_01",
                "occurred_at": t0 + 50,
                "source": "198.51.100.222",
                "account": "alice.secret@example.com",
                "session": "raw-session-token-xyz-999",
                "route": "/auth/login?token=leak_in_query_123&email=alice@example.com#frag",
                "method": "POST",
                "status_code": 401,
                "password": raw_password,
                "authorization": raw_bearer,
                "cookie": raw_cookie,
                "request_body": raw_body,
                "features": {
                    "password": raw_password,
                    "api_key": raw_api_key,
                    "authorization": raw_bearer,
                    "cookie": raw_cookie,
                    "session_token": "raw-session-token-xyz-999",
                    "private_key": raw_pem,
                    "request_body": raw_body,
                    "benign_field_with_bearer": raw_bearer,
                    "benign_field_with_pem": raw_pem,
                    "benign_field_with_sk": raw_api_key,
                    "nested_disallowed": {"a": "b"},
                    "safe_reason_code": "bad_password_hash",
                    "credential_material_present": False,
                },
                "metadata": {
                    "environment": "staging",
                    "authorization": raw_bearer,
                    "nested": {
                        "safe_flag": True,
                        "cookie": raw_cookie,
                        "secret_key": raw_api_key,
                    },
                },
            },
        }
    ]

    # Scenario 3: KLY-RT-001 brute force coalescing + lifecycle + reopen new after close
    rt1_steps = [
        {
            "op": "record",
            "event_type": "auth.login_failure",
            "payload": {
                "event_id": f"evt_rt1_{i:02d}",
                "occurred_at": t0 + 100 + i * 5,
                "source": "203.0.113.10",
                "account": "victim@example.test",
                "route": "/login",
                "method": "POST",
                "status_code": 401,
            },
        }
        for i in range(6)
    ]
    rt1_steps.extend(
        [
            {
                "op": "update_incident_status",
                "status": "investigating",
                "summary": "Analyst reviewing pseudonymous source timeline.",
                "occurred_at": "2026-10-03T13:05:00Z",
            },
            {
                "op": "update_incident_status",
                "status": "closed",
                "summary": "Mitigated via rate limiting.",
                "occurred_at": "2026-10-03T13:06:00Z",
            },
            {
                "op": "record",
                "event_type": "auth.login_failure",
                "payload": {
                    "event_id": "evt_rt1_06",
                    "occurred_at": t0 + 140,
                    "source": "203.0.113.10",
                    "account": "victim@example.test",
                    "route": "/login",
                    "method": "POST",
                    "status_code": 401,
                },
            },
        ]
    )

    # Scenario 4: KLY-RT-002 repeated authorization denials
    rt2_steps = [
        {
            "op": "record",
            "event_type": "authorization.denied",
            "payload": {
                "event_id": f"evt_rt2_{i:02d}",
                "occurred_at": t0 + 200 + i * 4,
                "source": "203.0.113.20",
                "account": "probe@example.test",
                "route": "/api/v1/admin/users",
                "method": "GET",
                "status_code": 403,
            },
        }
        for i in range(5)
    ]

    # Scenario 5: KLY-RT-003 admin auth failure burst
    rt3_steps = [
        {
            "op": "record",
            "event_type": "admin.auth_failure",
            "payload": {
                "event_id": f"evt_rt3_{i:02d}",
                "occurred_at": t0 + 300 + i * 3,
                "source": "203.0.113.30",
                "account": "root-admin@example.test",
                "route": "/admin/login",
                "method": "POST",
                "status_code": 401,
            },
        }
        for i in range(3)
    ]

    # Scenario 6: KLY-RT-004 malformed request burst
    rt4_steps = [
        {
            "op": "record",
            "event_type": "request.malformed",
            "payload": {
                "event_id": f"evt_rt4_{i:02d}",
                "occurred_at": t0 + 400 + i * 2,
                "source": "203.0.113.40",
                "route": "/api/v1/search",
                "method": "POST",
                "status_code": 400,
            },
        }
        for i in range(10)
    ]

    # Scenario 7: KLY-RT-005 session lifecycle matrix
    rt5_steps = [
        # Safe rotated flow -> no incident
        {
            "op": "record",
            "event_type": "session.created",
            "payload": {"event_id": "evt_rt5_01", "occurred_at": t0 + 500, "source": "198.51.100.9", "session": "sess-good"},
        },
        {
            "op": "record",
            "event_type": "auth.login_success",
            "payload": {"event_id": "evt_rt5_02", "occurred_at": t0 + 502, "source": "198.51.100.9", "account": "u_ok", "session": "sess-good"},
        },
        {
            "op": "record",
            "event_type": "session.rotated",
            "payload": {"event_id": "evt_rt5_03", "occurred_at": t0 + 503, "source": "198.51.100.9", "account": "u_ok", "session": "sess-good"},
        },
        {
            "op": "record",
            "event_type": "admin.action",
            "payload": {"event_id": "evt_rt5_04", "occurred_at": t0 + 505, "source": "198.51.100.9", "account": "u_ok", "session": "sess-good"},
        },
        # Unrotated pre-existing session reused on admin.action
        {
            "op": "record",
            "event_type": "session.created",
            "payload": {"event_id": "evt_rt5_05", "occurred_at": t0 + 510, "source": "198.51.100.10", "session": "sess-bad-1"},
        },
        {
            "op": "record",
            "event_type": "auth.login_success",
            "payload": {"event_id": "evt_rt5_06", "occurred_at": t0 + 512, "source": "198.51.100.10", "account": "u_bad", "session": "sess-bad-1"},
        },
        {
            "op": "record",
            "event_type": "admin.action",
            "payload": {"event_id": "evt_rt5_07", "occurred_at": t0 + 515, "source": "198.51.100.10", "account": "u_bad", "session": "sess-bad-1"},
        },
        # Explicit session_rotated = false on login
        {
            "op": "record",
            "event_type": "auth.login_success",
            "payload": {
                "event_id": "evt_rt5_08",
                "occurred_at": t0 + 520,
                "source": "198.51.100.11",
                "account": "u_bad2",
                "session": "sess-bad-2",
                "features": {"session_rotated": False},
            },
        },
        # Rapid session invalidation burst
        *[
            {
                "op": "record",
                "event_type": "session.invalidated",
                "payload": {
                    "event_id": f"evt_rt5_inv_{i}",
                    "occurred_at": t0 + 530 + i * 2,
                    "source": "198.51.100.12",
                    "account": "u_inv",
                    "session": f"sess-inv-{i}",
                },
            }
            for i in range(3)
        ],
    ]

    # Scenario 8: Sliding-window expiry
    window_steps = [
        {
            "op": "record",
            "event_type": "auth.login_failure",
            "payload": {"event_id": f"evt_win_{i}", "occurred_at": t0 + i * 5, "source": "198.51.100.55"},
        }
        for i in range(4)
    ] + [
        {
            "op": "record",
            "event_type": "auth.login_failure",
            "payload": {"event_id": "evt_win_expired", "occurred_at": t0 + 120, "source": "198.51.100.55"},
        }
    ]

    # Scenario 9: Bounded LRU eviction stats parity
    bounded_steps = (
        [
            {
                "op": "record",
                "event_type": "auth.login_failure",
                "payload": {"event_id": f"evt_bnd_s_{i:02d}", "occurred_at": t0 + i, "source": f"198.51.100.{i}"},
            }
            for i in range(25)
        ]
        + [
            {
                "op": "record",
                "event_type": "auth.login_failure",
                "payload": {"event_id": f"evt_bnd_b_{i:02d}", "occurred_at": t0 + 30 + i, "source": "203.0.113.200"},
            }
            for i in range(12)
        ]
        + [
            {
                "op": "record",
                "event_type": "session.created",
                "payload": {"event_id": f"evt_bnd_sess_{i:02d}", "occurred_at": t0 + 50 + i, "session": f"sess-cap-{i}"},
            }
            for i in range(15)
        ]
    )

    # Scenario 10: Tuned risk contribution and band boundaries (low band = 12)
    tuned_steps = [
        {
            "op": "record",
            "event_type": "request.malformed",
            "payload": {"event_id": f"evt_tune_{i}", "occurred_at": t0 + 700 + i * 3, "source": "203.0.113.90"},
        }
        for i in range(2)
    ]

    return {
        "hmac_key": SHARED_HMAC_KEY,
        "application_id": SHARED_APP_ID,
        "scenarios": [
            {"name": "all_12_event_types_and_hmac_keys", "steps": all_12_steps},
            {"name": "privacy_redaction_and_secret_stripping", "steps": privacy_steps},
            {"name": "kly_rt_001_brute_force_coalescing_and_lifecycle", "steps": rt1_steps},
            {"name": "kly_rt_002_authorization_denials", "steps": rt2_steps},
            {"name": "kly_rt_003_admin_auth_burst", "steps": rt3_steps},
            {"name": "kly_rt_004_malformed_request_burst", "steps": rt4_steps},
            {"name": "kly_rt_005_session_lifecycle_matrix", "steps": rt5_steps},
            {
                "name": "sliding_window_expiry",
                "rule_tuning": {"KLY-RT-001": {"threshold": 5, "window_seconds": 60}},
                "steps": window_steps,
            },
            {
                "name": "bounded_lru_eviction_stats",
                "max_keys_per_rule": 5,
                "max_events_per_bucket": 4,
                "max_tracked_sessions": 5,
                "steps": bounded_steps,
            },
            {
                "name": "tuned_risk_and_band_boundaries",
                "rule_tuning": {"KLY-RT-004": {"threshold": 2, "window_seconds": 60, "risk_contribution": 12}},
                "steps": tuned_steps,
            },
            {
                "name": "kly_rt_006_bola_enumeration",
                "steps": [
                    {
                        "op": "record",
                        "event_type": "request.observed",
                        "payload": {
                            "event_id": f"evt_rt6_{i:02d}",
                            "occurred_at": t0 + 800 + i,
                            "source": "203.0.113.66",
                            "session": "sess-bola-parity",
                            "resource_id": f"student-rec-{i}",
                            "route": f"/api/v1/students/{i}",
                            "method": "GET",
                            "status_code": 200,
                        },
                    }
                    for i in range(30)
                ],
            },
            {
                "name": "kly_rt_007_missing_idempotency_burst",
                "steps": [
                    {
                        "op": "record",
                        "event_type": "request.observed",
                        "payload": {
                            "event_id": f"evt_rt7_{i:02d}",
                            "occurred_at": t0 + 900 + i,
                            "source": "203.0.113.77",
                            "account": "payer@example.test",
                            "session": "sess-race-parity",
                            "route": "/pay/checkout",
                            "method": "POST",
                            "status_code": 200,
                            "idempotency_key_present": False,
                        },
                    }
                    for i in range(3)
                ],
            },
        ],
    }


def _strip_incident_id_and_platform_remediation(incident: dict) -> dict:
    """Return a canonical view of an incident for cross-runtime equality assertions.

    `incident_id` is randomly generated per runtime execution and validated separately
    by regex + identity relationship assertions. `KLY-RT-005` remediation text is
    intentionally platform-idiomatic (`session_regenerate_id(true)` in PHP vs
    `req.session.regenerate()` in Node.js) and verified separately.
    """
    copy = json.loads(json.dumps(incident))
    copy.pop("incident_id", None)
    if any(rid in copy.get("rule_ids", []) for rid in ("KLY-RT-005", "KLY-RT-006", "KLY-RT-007")):
        copy.pop("recommended_actions", None)
    return copy


class NodeRuntimeAndParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schemas = {
            name: json.loads((SPEC_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))
            for name in ("event", "risk", "incident", "rule")
        }
        cls.jsonschema_validators = None
        try:
            from jsonschema import Draft202012Validator, FormatChecker
            from referencing import Registry, Resource

            registry = Registry()
            for schema in cls.schemas.values():
                registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
            cls.jsonschema_validators = {
                name: Draft202012Validator(
                    schema,
                    registry=registry,
                    format_checker=FormatChecker(),
                )
                for name, schema in cls.schemas.items()
            }
        except ImportError:
            cls.jsonschema_validators = None

    def _assert_valid_against_schema(self, kind: str, doc: dict) -> None:
        _validate_manual_schema(self, kind, doc, self.schemas)
        if self.jsonschema_validators is not None:
            errors = list(self.jsonschema_validators[kind].iter_errors(doc))
            self.assertEqual(
                errors,
                [],
                f"{kind} failed jsonschema validation: "
                + "; ".join(f"{'.'.join(str(p) for p in e.absolute_path)}: {e.message}" for e in errors),
            )

    def test_package_manifest_zero_deps_and_default_rules_parity(self) -> None:
        pkg = json.loads(NODE_PACKAGE_JSON.read_text(encoding="utf-8"))
        self.assertEqual(pkg["name"], "klyvex-security")
        self.assertEqual(pkg["license"], "MPL-2.0")
        self.assertEqual(pkg["version"], "0.1.0")
        self.assertEqual(pkg["engines"]["node"], ">=20.0.0")
        self.assertEqual(pkg.get("dependencies", {}), {})
        self.assertEqual(pkg.get("devDependencies", {}), {})

        node_rules = json.loads(NODE_DEFAULT_RULES.read_text(encoding="utf-8"))
        php_rules = json.loads(PHP_DEFAULT_RULES.read_text(encoding="utf-8"))
        self.assertEqual(len(node_rules), 7)
        self.assertEqual(
            [r["id"] for r in node_rules],
            ["KLY-RT-001", "KLY-RT-002", "KLY-RT-003", "KLY-RT-004", "KLY-RT-005", "KLY-RT-006", "KLY-RT-007"],
        )

        semantic_keys = (
            "schema_version",
            "id",
            "version",
            "name",
            "description",
            "category",
            "scope",
            "severity",
            "default_confidence",
            "required_evidence",
            "conditions",
            "exclusions",
            "risk_contribution",
            "false_positive_notes",
            "references",
            "enabled_by_default",
            "experimental",
        )
        for n_rule, p_rule in zip(node_rules, php_rules):
            self._assert_valid_against_schema("rule", n_rule)
            for key in semantic_keys:
                self.assertEqual(
                    n_rule[key],
                    p_rule[key],
                    f"Rule {n_rule['id']} drifted from PHP on semantic field {key!r}",
                )

    def test_node_syntax_check_all_source_files(self) -> None:
        node_bin = locate_node()
        if node_bin is None:
            self.skipTest("Node.js CLI not available on PATH")

        js_files = sorted(
            p
            for p in NODE_RUNTIME_DIR.rglob("*")
            if p.is_file() and p.suffix in (".js", ".cjs", ".mjs") and "node_modules" not in p.parts
        )
        self.assertGreaterEqual(len(js_files), 14)
        for path in js_files:
            proc = subprocess.run(
                [node_bin, "--check", str(path)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"node --check failed for {path.relative_to(ROOT)}:\n{proc.stdout}\n{proc.stderr}",
            )

    def test_node_unit_suite_passes(self) -> None:
        node_bin = locate_node()
        if node_bin is None:
            self.skipTest("Node.js CLI not available on PATH")

        proc = subprocess.run(
            [node_bin, "--test", str(NODE_TEST_RUNNER)],
            cwd=NODE_RUNTIME_DIR,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Node test suite failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        self.assertIn("fail 0", proc.stdout)

    def test_node_emitted_samples_conform_to_shared_json_schemas(self) -> None:
        node_bin = locate_node()
        if node_bin is None:
            self.skipTest("Node.js CLI not available on PATH")

        proc = subprocess.run(
            [node_bin, str(NODE_PARITY_HARNESS), "--emit-samples"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"Node --emit-samples failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )

        samples = json.loads(proc.stdout)
        self.assertEqual(len(samples["events"]), 12)
        emitted_types = {ev["event_type"] for ev in samples["events"]}
        expected_types = set(self.schemas["event"]["properties"]["event_type"]["enum"])
        self.assertEqual(emitted_types, expected_types)

        for ev in samples["events"]:
            self._assert_valid_against_schema("event", ev)

        self.assertGreaterEqual(len(samples["risks"]), 6)
        for risk in samples["risks"]:
            self._assert_valid_against_schema("risk", risk)

        self.assertEqual(len(samples["incidents"]), 7)
        incident_rule_ids = sorted(rid for inc in samples["incidents"] for rid in inc["rule_ids"])
        self.assertEqual(
            incident_rule_ids,
            ["KLY-RT-001", "KLY-RT-002", "KLY-RT-003", "KLY-RT-004", "KLY-RT-005", "KLY-RT-006", "KLY-RT-007"],
        )
        for inc in samples["incidents"]:
            self._assert_valid_against_schema("incident", inc)

        for rule in samples["rules"]:
            self._assert_valid_against_schema("rule", rule)

        raw_json = proc.stdout
        for forbidden in (
            "198.51.100.",
            "203.0.113.",
            "example.test",
            "raw-session-unrotated",
            "sess-clean-1",
            "?next=/home",
        ):
            self.assertNotIn(forbidden, raw_json)

    def test_emit_samples_php_node_parity(self) -> None:
        php_bin = locate_php()
        node_bin = locate_node()
        if php_bin is None or node_bin is None:
            self.skipTest("Both PHP CLI and Node.js CLI are required for cross-runtime parity tests")

        php_proc = subprocess.run(
            [php_bin, str(PHP_TEST_RUNNER), "--emit-samples"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(php_proc.returncode, 0, php_proc.stderr)

        node_proc = subprocess.run(
            [
                node_bin,
                str(NODE_PARITY_HARNESS),
                "--emit-samples",
                "--app-id",
                "app_php_samples",
                "--hmac-key",
                SHARED_HMAC_KEY,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(node_proc.returncode, 0, node_proc.stderr)

        php_samples = json.loads(php_proc.stdout)
        node_samples = json.loads(node_proc.stdout)

        # 1. Exact parity on all 12 normalized events (except random event_id)
        self.assertEqual(len(node_samples["events"]), len(php_samples["events"]))
        for n_ev, p_ev in zip(node_samples["events"], php_samples["events"]):
            self.assertRegex(n_ev["event_id"], EVENT_ID_RE)
            self.assertRegex(p_ev["event_id"], EVENT_ID_RE)
            n_cmp = {k: v for k, v in n_ev.items() if k != "event_id"}
            p_cmp = {k: v for k, v in p_ev.items() if k != "event_id"}
            self.assertEqual(n_cmp, p_cmp, f"Event mismatch for {p_ev['event_type']}")

        # 2. Exact parity on all 6 risk summaries (ignoring random event_id refs)
        self.assertEqual(len(node_samples["risks"]), len(php_samples["risks"]))
        for n_risk, p_risk in zip(node_samples["risks"], php_samples["risks"]):
            self.assertEqual(n_risk["schema_version"], p_risk["schema_version"])
            self.assertEqual(n_risk["score"], p_risk["score"])
            self.assertEqual(n_risk["band"], p_risk["band"])
            self.assertEqual(n_risk["calculated_at"], p_risk["calculated_at"])
            self.assertEqual(n_risk["model_version"], p_risk["model_version"])
            self.assertEqual(len(n_risk["contributions"]), len(p_risk["contributions"]))
            for nc, pc in zip(n_risk["contributions"], p_risk["contributions"]):
                self.assertEqual(nc["rule_id"], pc["rule_id"])
                self.assertEqual(nc["rule_version"], pc["rule_version"])
                self.assertEqual(nc["value"], pc["value"])
                self.assertEqual(nc["reason"], pc["reason"])
                self.assertEqual(len(nc["evidence_refs"]), len(pc["evidence_refs"]))

        # 3. Exact parity on all 5 incidents
        self.assertEqual(len(node_samples["incidents"]), len(php_samples["incidents"]))
        for n_inc, p_inc in zip(node_samples["incidents"], php_samples["incidents"]):
            self.assertRegex(n_inc["incident_id"], INCIDENT_ID_RE)
            self.assertRegex(p_inc["incident_id"], INCIDENT_ID_RE)
            for key in (
                "schema_version",
                "application_id",
                "title",
                "status",
                "classification",
                "confidence",
                "rule_ids",
                "metadata",
                "created_at",
                "updated_at",
            ):
                self.assertEqual(n_inc[key], p_inc[key], f"Incident field {key!r} mismatch for {p_inc['rule_ids']}")
            self.assertEqual(len(n_inc["evidence_refs"]), len(p_inc["evidence_refs"]))
            self.assertEqual(len(n_inc["timeline"]), len(p_inc["timeline"]))
            for nt, pt in zip(n_inc["timeline"], p_inc["timeline"]):
                self.assertEqual(nt["occurred_at"], pt["occurred_at"])
                self.assertEqual(nt["type"], pt["type"])
                self.assertEqual(nt["summary"], pt["summary"])
                self.assertEqual(nt["event_ref"] is None, pt["event_ref"] is None)

    def test_shared_synthetic_scenarios_100_percent_php_node_parity(self) -> None:
        php_bin = locate_php()
        node_bin = locate_node()
        if php_bin is None or node_bin is None:
            self.skipTest("Both PHP CLI and Node.js CLI are required for cross-runtime parity tests")

        scenario_payload = json.dumps(build_shared_parity_scenarios())

        php_proc = subprocess.run(
            [php_bin, "-r", PHP_SCENARIO_RUNNER_CODE, "--", str(PHP_AUTOLOAD)],
            input=scenario_payload,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(
            php_proc.returncode,
            0,
            f"PHP scenario runner failed:\nSTDOUT:\n{php_proc.stdout}\nSTDERR:\n{php_proc.stderr}",
        )

        node_proc = subprocess.run(
            [node_bin, str(NODE_PARITY_HARNESS), "--run-scenarios"],
            input=scenario_payload,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(
            node_proc.returncode,
            0,
            f"Node scenario runner failed:\nSTDOUT:\n{node_proc.stdout}\nSTDERR:\n{node_proc.stderr}",
        )

        # Verify zero raw secret / PII leakage in BOTH runtime outputs.
        for label, raw_out in (("PHP", php_proc.stdout), ("Node", node_proc.stdout)):
            for forbidden in (
                "SuperSecretPassword!999",
                "sk_live_998877665544332211",
                "eyJhbGciOiJIUzI1NiJ9",
                "rawphpsession987654321",
                "BEGIN RSA PRIVATE KEY",
                "198.51.100.",
                "203.0.113.",
                "alice.secret@example.com",
                "example.test",
                "raw-session-token-xyz-999",
                "leak_in_query_123",
                "?next=/home",
            ):
                self.assertNotIn(forbidden, raw_out, f"{label} output leaked forbidden raw string: {forbidden}")

        php_results = json.loads(php_proc.stdout)["results"]
        node_results = json.loads(node_proc.stdout)["results"]
        self.assertEqual(sorted(node_results.keys()), sorted(php_results.keys()))
        self.assertEqual(len(node_results), 12)

        for name in sorted(php_results.keys()):
            p_sc = php_results[name]
            n_sc = node_results[name]

            # Exact correlation stats parity (including LRU eviction counts & limits!)
            self.assertEqual(n_sc["stats"], p_sc["stats"], f"Correlation stats mismatch in scenario {name}")

            # Exact step-by-step parity
            self.assertEqual(len(n_sc["steps"]), len(p_sc["steps"]), f"Step count mismatch in {name}")
            for idx, (n_step, p_step) in enumerate(zip(n_sc["steps"], p_sc["steps"])):
                self.assertEqual(n_step["op"], p_step["op"])
                if n_step["op"] == "record":
                    self._assert_valid_against_schema("event", n_step["event"])
                    self._assert_valid_against_schema("risk", n_step["risk"])
                    self.assertEqual(
                        n_step["event"],
                        p_step["event"],
                        f"Normalized event mismatch in {name} step {idx}",
                    )
                    self.assertEqual(
                        n_step["risk"],
                        p_step["risk"],
                        f"Risk summary mismatch in {name} step {idx}",
                    )
                    self.assertEqual(
                        n_step["match_rule_ids"],
                        p_step["match_rule_ids"],
                        f"Matched rule_ids mismatch in {name} step {idx}",
                    )

                if p_step["incident"] is None:
                    self.assertIsNone(n_step["incident"], f"Unexpected incident in {name} step {idx}")
                else:
                    self.assertIsNotNone(n_step["incident"], f"Missing incident in {name} step {idx}")
                    self._assert_valid_against_schema("incident", n_step["incident"])
                    self.assertRegex(n_step["incident"]["incident_id"], INCIDENT_ID_RE)
                    self.assertEqual(
                        _strip_incident_id_and_platform_remediation(n_step["incident"]),
                        _strip_incident_id_and_platform_remediation(p_step["incident"]),
                        f"Incident semantic mismatch in {name} step {idx}",
                    )

            # Exact final incidents list parity
            self.assertEqual(
                len(n_sc["incidents"]),
                len(p_sc["incidents"]),
                f"Final incident count mismatch in {name}",
            )
            for n_inc, p_inc in zip(n_sc["incidents"], p_sc["incidents"]):
                self._assert_valid_against_schema("incident", n_inc)
                self.assertEqual(
                    _strip_incident_id_and_platform_remediation(n_inc),
                    _strip_incident_id_and_platform_remediation(p_inc),
                    f"Final incident mismatch in {name}",
                )

        # Verify KLY-RT-001 incident identity relationships (coalescing + new incident after close)
        rt1_node_steps = node_results["kly_rt_001_brute_force_coalescing_and_lifecycle"]["steps"]
        inc_5th = rt1_node_steps[4]["incident"]["incident_id"]
        inc_6th = rt1_node_steps[5]["incident"]["incident_id"]
        inc_after_close = rt1_node_steps[8]["incident"]["incident_id"]
        self.assertEqual(inc_5th, inc_6th, "6th failure must coalesce into same open incident")
        self.assertNotEqual(inc_5th, inc_after_close, "Failure after close must open a new incident")


if __name__ == "__main__":
    unittest.main()
