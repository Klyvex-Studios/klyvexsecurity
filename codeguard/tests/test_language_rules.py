# SPDX-License-Identifier: MPL-2.0
"""Comprehensive unit tests for CodeGuard experimental language-aware security rules."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from codeguard.core import (
    CodeGuardError,
    ScanContext,
    ScannerRegistry,
    build_report,
    validate_finding,
)
from codeguard.scanners.language_rules import (
    MAX_FILE_BYTES,
    RULE_CATALOG,
    RuleMetadata,
    detect_frameworks,
    scan_language_rules,
    scanner,
    unsupported_framework_rules,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SAFE_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "safe" / "language_rules"
VULN_FIXTURES = REPO_ROOT / "tests" / "fixtures" / "vulnerable" / "language_rules"


def _scan(root: Path, enabled_rules: list[str] | None = None) -> list[dict[str, object]]:
    ctx = ScanContext(root=root, git_root=None)
    findings = scan_language_rules(ctx, enabled_rules=enabled_rules)
    for finding in findings:
        validated = validate_finding(finding)
        assert validated == finding
    return findings


class RuleCatalogAndFrameworkDetectionTests(unittest.TestCase):
    def test_catalog_contains_all_seven_families_in_priority_order(self) -> None:
        expected_order = [
            "KLY-SESSION-001",
            "KLY-SESSION-002",
            "KLY-FILE-001",
            "KLY-FILE-002",
            "KLY-SQL-001",
            "KLY-XSS-001",
            "KLY-CSRF-001",
            "KLY-RATE-001",
            "KLY-CODE-001",
        ]
        self.assertEqual(list(RULE_CATALOG.keys()), expected_order)
        for rule_id, meta in RULE_CATALOG.items():
            self.assertIsInstance(meta, RuleMetadata)
            self.assertEqual(meta.rule_id, rule_id)
            self.assertTrue(meta.version)
            self.assertTrue(meta.languages)
            self.assertTrue(meta.frameworks)
            self.assertFalse(meta.enabled_by_default)
            self.assertTrue(meta.experimental)
            self.assertTrue(meta.coverage_limits)

    def test_framework_detection_explicit_and_fail_closed(self) -> None:
        self.assertIn("laravel", detect_frameworks(VULN_FIXTURES / "kly_csrf_001_laravel"))
        self.assertIn("express", detect_frameworks(VULN_FIXTURES / "kly_csrf_001_express"))
        self.assertEqual(detect_frameworks(SAFE_FIXTURES / "kly_csrf_001_generic_php"), {})
        self.assertEqual(detect_frameworks(SAFE_FIXTURES / "kly_csrf_001_generic_node"), {})
        self.assertEqual(detect_frameworks(REPO_ROOT / "does-not-exist-klyvex-path"), {})

    def test_unsupported_framework_rules_reported_cleanly(self) -> None:
        generic_php_report = unsupported_framework_rules(
            SAFE_FIXTURES / "kly_csrf_001_generic_php"
        )
        self.assertEqual(set(generic_php_report), {"KLY-CSRF-001", "KLY-RATE-001"})
        for message in generic_php_report.values():
            self.assertIn("Unsupported", message)

        laravel_report = unsupported_framework_rules(VULN_FIXTURES / "kly_csrf_001_laravel")
        self.assertEqual(laravel_report, {})

    def test_unknown_rule_id_fails_closed(self) -> None:
        ctx = ScanContext(root=SAFE_FIXTURES / "kly_sql_001_php", git_root=None)
        with self.assertRaises(CodeGuardError):
            scan_language_rules(ctx, enabled_rules=["KLY-UNKNOWN-999"])
        with self.assertRaises(CodeGuardError):
            scanner(enabled_rules=["KLY-UNKNOWN-999"])

    def test_empty_enabled_rules_returns_no_findings(self) -> None:
        findings = _scan(VULN_FIXTURES / "kly_sql_001_php", enabled_rules=[])
        self.assertEqual(findings, [])


class SessionRulesTests(unittest.TestCase):
    def test_session_001_laravel_vulnerable_and_safe(self) -> None:
        vuln = _scan(VULN_FIXTURES / "kly_session_001_laravel", ["KLY-SESSION-001"])
        settings = {f["metadata"]["setting"] for f in vuln}
        self.assertEqual(settings, {"secure", "http_only", "same_site"})
        for f in vuln:
            self.assertEqual(f["rule_id"], "KLY-SESSION-001")
            self.assertEqual(f["confidence"], "confirmed")
            self.assertEqual(f["metadata"]["framework"], "laravel")

        safe = _scan(SAFE_FIXTURES / "kly_session_001_laravel", ["KLY-SESSION-001"])
        self.assertEqual(safe, [])

    def test_session_001_express_vulnerable_and_safe(self) -> None:
        vuln = _scan(VULN_FIXTURES / "kly_session_001_express", ["KLY-SESSION-001"])
        settings = {f["metadata"]["setting"] for f in vuln}
        self.assertEqual(settings, {"secure", "httpOnly", "sameSite"})
        for f in vuln:
            self.assertEqual(f["metadata"]["framework"], "express")

        safe = _scan(SAFE_FIXTURES / "kly_session_001_express", ["KLY-SESSION-001"])
        self.assertEqual(safe, [])

    def test_session_001_generic_php_vulnerable_and_safe(self) -> None:
        vuln = _scan(VULN_FIXTURES / "kly_session_001_php", ["KLY-SESSION-001"])
        self.assertGreaterEqual(len(vuln), 4)
        settings = {f["metadata"]["setting"] for f in vuln}
        self.assertIn("session.cookie_secure", settings)
        self.assertIn("session.cookie_httponly", settings)
        self.assertIn("secure", settings)
        self.assertIn("httponly", settings)

        safe = _scan(SAFE_FIXTURES / "kly_session_001_php", ["KLY-SESSION-001"])
        self.assertEqual(safe, [])

    def test_session_002_php_and_express_vulnerable_and_safe(self) -> None:
        php_vuln = _scan(VULN_FIXTURES / "kly_session_002_php", ["KLY-SESSION-002"])
        self.assertEqual(len(php_vuln), 2)
        missing_php = {c for f in php_vuln for c in f["metadata"]["missing_controls"]}
        self.assertEqual(missing_php, {"session_regeneration", "session_invalidation"})

        php_safe = _scan(SAFE_FIXTURES / "kly_session_002_php", ["KLY-SESSION-002"])
        self.assertEqual(php_safe, [])

        exp_vuln = _scan(VULN_FIXTURES / "kly_session_002_express", ["KLY-SESSION-002"])
        self.assertEqual(len(exp_vuln), 2)
        missing_exp = {c for f in exp_vuln for c in f["metadata"]["missing_controls"]}
        self.assertEqual(missing_exp, {"session_regeneration", "session_invalidation"})

        exp_safe = _scan(SAFE_FIXTURES / "kly_session_002_express", ["KLY-SESSION-002"])
        self.assertEqual(exp_safe, [])


class FileUploadAndTraversalRulesTests(unittest.TestCase):
    def test_file_001_php_and_express_vulnerable_and_safe(self) -> None:
        php_vuln = _scan(VULN_FIXTURES / "kly_file_001_php", ["KLY-FILE-001"])
        self.assertEqual(len(php_vuln), 1)
        self.assertEqual(php_vuln[0]["severity"], "critical")
        self.assertIn("opaque_generated_filename", php_vuln[0]["metadata"]["missing_controls"])
        self.assertIn("non_public_storage_directory", php_vuln[0]["metadata"]["missing_controls"])

        php_safe = _scan(SAFE_FIXTURES / "kly_file_001_php", ["KLY-FILE-001"])
        self.assertEqual(php_safe, [])

        exp_vuln = _scan(VULN_FIXTURES / "kly_file_001_express", ["KLY-FILE-001"])
        self.assertEqual(len(exp_vuln), 1)
        self.assertEqual(exp_vuln[0]["severity"], "critical")
        self.assertIn("opaque_generated_filename", exp_vuln[0]["metadata"]["missing_controls"])
        self.assertIn("server_side_type_validation", exp_vuln[0]["metadata"]["missing_controls"])

        exp_safe = _scan(SAFE_FIXTURES / "kly_file_001_express", ["KLY-FILE-001"])
        self.assertEqual(exp_safe, [])

    def test_file_002_php_and_node_vulnerable_and_safe(self) -> None:
        php_vuln = _scan(VULN_FIXTURES / "kly_file_002_php", ["KLY-FILE-002"])
        self.assertEqual(len(php_vuln), 2)
        sinks_php = {f["metadata"]["sink"] for f in php_vuln}
        self.assertEqual(sinks_php, {"file_get_contents", "unlink"})

        php_safe = _scan(SAFE_FIXTURES / "kly_file_002_php", ["KLY-FILE-002"])
        self.assertEqual(php_safe, [])

        node_vuln = _scan(VULN_FIXTURES / "kly_file_002_node", ["KLY-FILE-002"])
        self.assertEqual(len(node_vuln), 2)
        sinks_node = {f["metadata"]["sink"] for f in node_vuln}
        self.assertEqual(sinks_node, {"fs.readFile", "res.sendFile"})

        node_safe = _scan(SAFE_FIXTURES / "kly_file_002_node", ["KLY-FILE-002"])
        self.assertEqual(node_safe, [])


class SqlAndXssRulesTests(unittest.TestCase):
    def test_sql_001_php_and_node_vulnerable_and_safe(self) -> None:
        php_vuln = _scan(VULN_FIXTURES / "kly_sql_001_php", ["KLY-SQL-001"])
        self.assertEqual(len(php_vuln), 2)
        for f in php_vuln:
            self.assertIn(f["severity"], ("high", "critical"))

        php_safe = _scan(SAFE_FIXTURES / "kly_sql_001_php", ["KLY-SQL-001"])
        self.assertEqual(php_safe, [])

        node_vuln = _scan(VULN_FIXTURES / "kly_sql_001_node", ["KLY-SQL-001"])
        self.assertEqual(len(node_vuln), 2)
        for f in node_vuln:
            self.assertEqual(f["severity"], "critical")
            self.assertEqual(f["confidence"], "confirmed")

        node_safe = _scan(SAFE_FIXTURES / "kly_sql_001_node", ["KLY-SQL-001"])
        self.assertEqual(node_safe, [])

    def test_xss_001_php_blade_and_express_vulnerable_and_safe(self) -> None:
        php_vuln = _scan(VULN_FIXTURES / "kly_xss_001_php", ["KLY-XSS-001"])
        self.assertEqual(len(php_vuln), 3)
        sinks = {f["metadata"]["sink"] for f in php_vuln}
        self.assertEqual(sinks, {"echo", "print", "blade-raw"})

        php_safe = _scan(SAFE_FIXTURES / "kly_xss_001_php", ["KLY-XSS-001"])
        self.assertEqual(php_safe, [])

        exp_vuln = _scan(VULN_FIXTURES / "kly_xss_001_express", ["KLY-XSS-001"])
        self.assertEqual(len(exp_vuln), 1)
        self.assertEqual(exp_vuln[0]["metadata"]["sink"], "res.send")

        exp_safe = _scan(SAFE_FIXTURES / "kly_xss_001_express", ["KLY-XSS-001"])
        self.assertEqual(exp_safe, [])


class FrameworkOnlyCsrfAndRateRulesTests(unittest.TestCase):
    def test_csrf_001_laravel_express_and_generic_unsupported(self) -> None:
        lar_vuln = _scan(VULN_FIXTURES / "kly_csrf_001_laravel", ["KLY-CSRF-001"])
        self.assertEqual(len(lar_vuln), 1)
        self.assertEqual(lar_vuln[0]["confidence"], "confirmed")
        self.assertEqual(lar_vuln[0]["metadata"]["exclusion_pattern"], "*")

        lar_safe = _scan(SAFE_FIXTURES / "kly_csrf_001_laravel", ["KLY-CSRF-001"])
        self.assertEqual(lar_safe, [])

        exp_vuln = _scan(VULN_FIXTURES / "kly_csrf_001_express", ["KLY-CSRF-001"])
        self.assertEqual(len(exp_vuln), 1)
        self.assertEqual(exp_vuln[0]["confidence"], "likely")

        exp_safe = _scan(SAFE_FIXTURES / "kly_csrf_001_express", ["KLY-CSRF-001"])
        self.assertEqual(exp_safe, [])

        # Generic PHP and generic Node MUST NOT be flagged
        self.assertEqual(_scan(SAFE_FIXTURES / "kly_csrf_001_generic_php", ["KLY-CSRF-001"]), [])
        self.assertEqual(_scan(SAFE_FIXTURES / "kly_csrf_001_generic_node", ["KLY-CSRF-001"]), [])

    def test_rate_001_laravel_express_confidence_cap_and_gateway_notice(self) -> None:
        lar_vuln = _scan(VULN_FIXTURES / "kly_rate_001_laravel", ["KLY-RATE-001"])
        self.assertEqual(len(lar_vuln), 2)
        for f in lar_vuln:
            self.assertIn(f["confidence"], ("requires_review", "likely"))
            self.assertNotEqual(f["confidence"], "confirmed")
            self.assertTrue(f["metadata"]["external_controls_possible"])
            self.assertIn("gateway", str(f["description"]).lower())

        lar_safe = _scan(SAFE_FIXTURES / "kly_rate_001_laravel", ["KLY-RATE-001"])
        self.assertEqual(lar_safe, [])

        exp_vuln = _scan(VULN_FIXTURES / "kly_rate_001_express", ["KLY-RATE-001"])
        self.assertEqual(len(exp_vuln), 2)
        for f in exp_vuln:
            self.assertIn(f["confidence"], ("requires_review", "likely"))
            self.assertNotEqual(f["confidence"], "confirmed")
            self.assertTrue(f["metadata"]["external_controls_possible"])
            self.assertIn("reverse proxy", str(f["description"]).lower())

        exp_safe = _scan(SAFE_FIXTURES / "kly_rate_001_express", ["KLY-RATE-001"])
        self.assertEqual(exp_safe, [])

        # Generic PHP and generic Node MUST NOT be flagged
        self.assertEqual(_scan(SAFE_FIXTURES / "kly_csrf_001_generic_php", ["KLY-RATE-001"]), [])
        self.assertEqual(_scan(SAFE_FIXTURES / "kly_csrf_001_generic_node", ["KLY-RATE-001"]), [])


class DynamicExecutionRuleTests(unittest.TestCase):
    def test_code_001_php_and_node_vulnerable_and_safe(self) -> None:
        php_vuln = _scan(VULN_FIXTURES / "kly_code_001_php", ["KLY-CODE-001"])
        self.assertEqual(len(php_vuln), 2)
        primitives_php = {f["metadata"]["primitive"] for f in php_vuln}
        self.assertEqual(primitives_php, {"assert", "shell_exec"})
        signals_php = {s for f in php_vuln for s in f["metadata"]["detected_signals"]}
        self.assertEqual(signals_php, {"untrusted_input", "decoding_obfuscation_chain"})

        php_safe = _scan(SAFE_FIXTURES / "kly_code_001_php", ["KLY-CODE-001"])
        self.assertEqual(php_safe, [])

        node_vuln = _scan(VULN_FIXTURES / "kly_code_001_node", ["KLY-CODE-001"])
        self.assertEqual(len(node_vuln), 2)
        primitives_node = {f["metadata"]["primitive"] for f in node_vuln}
        self.assertEqual(primitives_node, {"eval", "child_process.exec"})

        node_safe = _scan(SAFE_FIXTURES / "kly_code_001_node", ["KLY-CODE-001"])
        self.assertEqual(node_safe, [])

    def test_code_001_php_eval_obfuscation_chains_in_memory(self) -> None:
        # Test eval + base64_decode/gzinflate in memory so Windows AV does not
        # quarantine synthetic PHP webshell-like files on developer workstations.
        from codeguard.scanners.language_rules import _SourceFile, _check_code_001

        code = (
            "<?php\n"
            "$a = base64_decode($encoded);\n"
            "eval($a);\n"
            "eval(gzinflate($compressed));\n"
        )
        src = _SourceFile(
            rel_path="synthetic_eval.php",
            language="php",
            is_blade=False,
            raw=code,
            stripped=code,
            lines=tuple(code.splitlines()),
            stripped_lines=tuple(code.splitlines()),
        )
        findings = _check_code_001([src], {})
        self.assertEqual(len(findings), 2)
        for f in findings:
            self.assertEqual(f["rule_id"], "KLY-CODE-001")
            self.assertEqual(f["metadata"]["primitive"], "eval")
            self.assertIn("decoding_obfuscation_chain", f["metadata"]["detected_signals"])
            validate_finding(f)


class ScannerSafetyBoundsAndIntegrationTests(unittest.TestCase):
    def test_scanner_integrates_with_registry_and_build_report(self) -> None:
        registry = ScannerRegistry()
        registry.register(scanner())
        ctx = ScanContext(root=VULN_FIXTURES / "kly_sql_001_php", git_root=None)
        report = build_report("full", ctx, registry)
        self.assertEqual(report["scanners"], ["language-rules"])
        self.assertGreaterEqual(report["finding_count"], 2)
        # Determinism check
        report_second = build_report("full", ctx, registry)
        self.assertEqual(report["findings"], report_second["findings"])

    def test_bounds_skips_oversized_binary_ignored_dirs_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Oversized file (> 256 KB) must be skipped
            oversized = root / "huge.php"
            oversized.write_text(
                "<?php\n" + ("// padding\n" * ((MAX_FILE_BYTES // 10) + 100)) + "echo $_GET['x'];\n",
                encoding="utf-8",
            )
            # 2. Binary file containing NUL byte must be skipped
            binary_file = root / "binary.php"
            binary_file.write_bytes(b"<?php\x00echo $_GET['x'];")
            # 3. Ignored directories (.git, node_modules, vendor, __pycache__) must be skipped
            for skipped in (".git", "node_modules", "vendor", "__pycache__"):
                sub = root / skipped
                sub.mkdir(parents=True, exist_ok=True)
                (sub / "ignored.php").write_text("<?php echo $_GET['x'];", encoding="utf-8")
            # 4. Commented-out code must not trigger false positives
            commented = root / "comments.php"
            commented.write_text(
                "<?php\n"
                "// echo $_GET['x'];\n"
                "/* eval(base64_decode($payload)); */\n"
                "# $pdo->query('SELECT * FROM users WHERE id = ' . $_GET['id']);\n",
                encoding="utf-8",
            )

            findings = _scan(root)
            self.assertEqual(findings, [])

    def test_no_raw_secret_values_leak_into_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_secret = "synthetic-super-secret-value-987654321"
            (root / "leak_check.php").write_text(
                f"<?php\n$api_key = '{fake_secret}';\necho $_GET['bio'];\n",
                encoding="utf-8",
            )
            findings = _scan(root, ["KLY-XSS-001"])
            self.assertEqual(len(findings), 1)
            serialized = json.dumps(findings)
            self.assertNotIn(fake_secret, serialized)


if __name__ == "__main__":
    unittest.main()
