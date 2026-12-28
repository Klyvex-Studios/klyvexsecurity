# SPDX-License-Identifier: MPL-2.0
"""Regression tests for CodeGuard AppSec sinks and rules/ai CLI commands."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from codeguard.cli import EXIT_OK, EXIT_POLICY, main
from codeguard.core import ScanContext, ScannerRegistry, validate_finding
from codeguard.scanners.appsec_sinks import scanner


class AppSecSinksTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)

    def _scan(self) -> list[dict[str, object]]:
        reg = ScannerRegistry()
        reg.register(scanner())
        ctx = ScanContext(root=self.root, git_root=None)
        findings = reg.collect(ctx)
        for item in findings:
            validate_finding(item)
        return findings

    def test_detects_all_five_high_signal_appsec_sinks(self) -> None:
        (self.root / "src").mkdir()
        (self.root / "src" / "client.js").write_text(
            "const https = require('node:https');\n"
            "const agent = new https.Agent({ rejectUnauthorized: false });\n"
            "const resetToken = Math.random().toString(36).slice(2);\n",
            encoding="utf-8",
        )
        (self.root / "src" / "cors.js").write_text(
            "app.use(cors({\n"
            "  origin: '*',\n"
            "  credentials: true,\n"
            "}));\n",
            encoding="utf-8",
        )
        (self.root / "src" / "controller.php").write_text(
            "<?php\n"
            "$obj = unserialize($_POST['payload']);\n"
            "$rows = DB::raw(\"SELECT * FROM users WHERE email = $email\");\n"
            "$legacy = md5($_POST['password']);\n",
            encoding="utf-8",
        )

        findings = self._scan()
        rule_ids = {f["rule_id"] for f in findings}
        self.assertEqual(
            rule_ids,
            {"KLY-TLS-001", "KLY-CORS-001", "KLY-DESER-001", "KLY-CRYPTO-001", "KLY-ORM-001"},
        )
        for f in findings:
            self.assertEqual(f["evidence"][0]["value"], "<redacted>")

    def test_ignores_safe_code_comments_and_localhost_tls(self) -> None:
        (self.root / "src").mkdir()
        (self.root / "src" / "safe.php").write_text(
            "<?php\n"
            "// unserialize($_POST['payload']);\n"
            "$safe = json_decode($input, true, 512, JSON_THROW_ON_ERROR);\n"
            "$ok = unserialize($blob, ['allowed_classes' => false]);\n"
            "$token = bin2hex(random_bytes(32));\n"
            "$hash = password_hash($password, PASSWORD_ARGON2ID);\n"
            "$rows = DB::select('SELECT * FROM users WHERE email = ?', [$email]);\n",
            encoding="utf-8",
        )
        (self.root / "src" / "safe.js").write_text(
            "const crypto = require('node:crypto');\n"
            "const token = crypto.randomBytes(32).toString('hex');\n"
            "const localDev = fetch('https://localhost:8443', { rejectUnauthorized: false });\n"
            "app.use(cors({ origin: 'https://app.example.test', credentials: true }));\n",
            encoding="utf-8",
        )
        (self.root / "src" / "safe.py").write_text(
            "import yaml\n"
            "data = yaml.safe_load('a: 1')\n"
            "data2 = yaml.load('a: 1', Loader=yaml.SafeLoader)\n",
            encoding="utf-8",
        )
        self.assertEqual(self._scan(), [])

    def test_tls_examples_in_documentation_and_real_options(self):
        (self.root / "catalog.ts").write_text(
            'const notes = [\n'
            '  "Never set NODE_TLS_REJECT_UNAUTHORIZED=0 or rejectUnauthorized: false",\n'
            '];\n'
            'const agent = new Agent({rejectUnauthorized: false});\n'
            'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n',
            encoding="utf-8",
        )
        hits = self._scan()
        self.assertEqual(sorted(f["location"]["line"] for f in hits), [4, 5])
        self.assertTrue(all(f["rule_id"] == "KLY-TLS-001" for f in hits))

    def test_cli_ci_fails_on_high_appsec_sink_and_rules_ai_work(self) -> None:
        (self.root / "app.js").write_text(
            "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n",
            encoding="utf-8",
        )
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["ci", "--project", str(self.root), "--format", "json"])
        self.assertEqual(rc, EXIT_POLICY)
        self.assertEqual(err.getvalue(), "")
        doc = json.loads(out.getvalue())
        self.assertEqual(doc["findings"][0]["rule_id"], "KLY-TLS-001")

        rules_out = io.StringIO()
        with contextlib.redirect_stdout(rules_out):
            rc_rules = main(["rules", "--pack", "30-modules", "--id", "KLY-AUTHZ-001", "--format", "json"])
        self.assertEqual(rc_rules, EXIT_OK)
        rules_data = json.loads(rules_out.getvalue())
        self.assertEqual(rules_data["count"], 1)
        self.assertEqual(rules_data["rules"][0]["id"], "KLY-AUTHZ-001")

        ai_out = io.StringIO()
        with contextlib.redirect_stdout(ai_out):
            rc_ai = main(["ai", "--format", "json"])
        self.assertEqual(rc_ai, EXIT_OK)
        ai_data = json.loads(ai_out.getvalue())
        self.assertEqual(ai_data["status"], "coming_soon")
        self.assertFalse(ai_data["local_core_requires_api_key"])

    def test_detects_weak_csp_and_missing_security_headers_in_deployment_configs(self) -> None:
        (self.root / "vercel.json").write_text(
            json.dumps(
                {
                    "headers": [
                        {
                            "source": "/(.*)",
                            "headers": [
                                {"key": "X-Frame-Options", "value": "DENY"},
                                {
                                    "key": "Content-Security-Policy",
                                    "value": "default-src 'self'; style-src 'self' 'unsafe-inline'",
                                },
                            ],
                        }
                    ]
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        (self.root / "next.config.mjs").write_text(
            "export default {\n"
            "  async headers() {\n"
            "    return [{ source: '/(.*)', headers: [\n"
            "      { key: 'Content-Security-Policy', value: \"default-src 'self'; script-src 'self' 'unsafe-eval'\" },\n"
            "    ]}];\n"
            "  },\n"
            "};\n",
            encoding="utf-8",
        )

        findings = self._scan()
        by_path = {(f["location"]["path"], f["rule_id"]) for f in findings}
        self.assertIn(("vercel.json", "KLY-CSP-001"), by_path)
        self.assertIn(("vercel.json", "KLY-HDR-001"), by_path)
        self.assertIn(("next.config.mjs", "KLY-CSP-001"), by_path)

    def test_hardened_vercel_json_and_report_only_csp_produce_no_findings(self) -> None:
        (self.root / "vercel.json").write_text(
            json.dumps(
                {
                    "headers": [
                        {
                            "source": "/(.*)",
                            "headers": [
                                {"key": "Strict-Transport-Security", "value": "max-age=63072000; includeSubDomains; preload"},
                                {"key": "X-Content-Type-Options", "value": "nosniff"},
                                {"key": "X-Frame-Options", "value": "DENY"},
                                {
                                    "key": "Content-Security-Policy",
                                    "value": "default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; object-src 'none'",
                                },
                                {
                                    "key": "Content-Security-Policy-Report-Only",
                                    "value": "default-src 'self'; style-src 'unsafe-inline'",
                                },
                            ],
                        }
                    ]
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        self.assertEqual(self._scan(), [])


if __name__ == "__main__":
    unittest.main()
