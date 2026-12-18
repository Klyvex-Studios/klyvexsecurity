"""Regression tests for the Issue #4 CLI contract."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.cli import (
    EXIT_CONFIG, EXIT_INTERNAL, EXIT_OK, EXIT_POLICY, EXIT_UNAVAILABLE, main, terminal_safe,
)
from codeguard.core import (
    CodeGuardError, Scanner, ScannerRegistry, create_context, discover_project,
    load_settings, validate_finding,
)


def synthetic_finding(*, severity: str = "high") -> dict[str, object]:
    return {
        "schema_version": "0.1.0",
        "finding_id": "synthetic-fixture-001",
        "rule_id": "KLY-GIT-001",
        "rule_version": "0.1.0",
        "title": "Synthetic finding for testing",
        "severity": severity,
        "confidence": "confirmed",
        "scope": "codeguard",
        "evidence": [{"type": "fixture", "summary": "Synthetic data only"}],
        "created_at": "2026-10-01T00:00:00Z",
    }


class CodeGuardCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)

    def invoke(self, *args: str, registry: ScannerRegistry | None = None):
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = main(list(args), registry=registry)
        return status, output.getvalue(), errors.getvalue()

    def test_project_discovery_without_git(self):
        (self.root / "package.json").write_text("{}", encoding="utf-8")
        nested = self.root / "src" / "nested"
        nested.mkdir(parents=True)
        root, git = discover_project(nested)
        self.assertEqual(root, self.root)
        self.assertIsNone(git)

    def test_nonexistent_project_fails_without_traceback(self):
        code, _, errors = self.invoke(
            "scan", "--project", str(self.root / "does-not-exist")
        )
        self.assertEqual(code, EXIT_CONFIG)
        self.assertNotIn("Traceback", errors)

    def test_empty_scan_is_explicitly_not_security_assurance(self):
        status, output, _ = self.invoke(
            "scan", "--project", str(self.root), "--format", "json"
        )
        self.assertEqual(status, EXIT_OK)
        document = json.loads(output)
        self.assertEqual(document["schema_version"], "0.1.0")
        self.assertEqual(document["findings"], [])
        self.assertEqual(document["scanners"], ["appsec-sinks", "dependency-inventory"])
        self.assertIn("coverage is limited", document["coverage_notice"])
        self.assertEqual(output, self.invoke(
            "scan", "--project", str(self.root), "--format", "json"
        )[1])

        # Explicit empty registry still reports zero scanners and non-assurance notice.
        status_empty, output_empty, _ = self.invoke(
            "scan", "--project", str(self.root), "--format", "json",
            registry=ScannerRegistry(),
        )
        self.assertEqual(status_empty, EXIT_OK)
        empty_doc = json.loads(output_empty)
        self.assertEqual(empty_doc["scanners"], [])
        self.assertIn("does not imply security", empty_doc["coverage_notice"])

    def test_default_scan_reports_dependency_findings(self):
        (self.root / "requirements.txt").write_text("requests==2.30.0\n", encoding="utf-8")
        status, output, errors = self.invoke(
            "scan", "--project", str(self.root), "--format", "json"
        )
        self.assertEqual(status, EXIT_OK)
        self.assertEqual(errors, "")
        document = json.loads(output)
        self.assertIn("dependency-inventory", document["scanners"])
        rule_ids = {item["rule_id"] for item in document["findings"]}
        self.assertIn("KLY-DEP-001", rule_ids)

    def test_dev_once_runs_baseline_and_exits_cleanly(self):
        (self.root / "app.py").write_text("x = 1\n", encoding="utf-8")
        code, output, errors = self.invoke(
            "dev", "--project", str(self.root), "--once", "--format", "json"
        )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(errors, "")
        document = json.loads(output)
        self.assertEqual(document["mode"], "dev")
        self.assertEqual(document["schema_version"], "0.1.0")
        self.assertEqual(document["findings"], [])
        self.assertEqual(document["watch"]["cycle"], 1)
        self.assertTrue(document["watch"]["baseline"])
        self.assertEqual(document["watch"]["tracked_file_count"], 1)
        self.assertFalse(document["watch"]["truncated"]["any"])
        self.assertIn("coverage is limited", document["coverage_notice"])
        # Byte-for-byte deterministic JSON output across repeated --once runs.
        self.assertEqual(
            output,
            self.invoke(
                "dev", "--project", str(self.root), "--once", "--format", "json"
            )[1],
        )

        code_text, text_out, text_err = self.invoke(
            "dev", "--project", str(self.root), "--once", "--format", "text"
        )
        self.assertEqual(code_text, EXIT_OK)
        self.assertEqual(text_err, "")
        self.assertIn("Klyvex CodeGuard | dev |", text_out)
        self.assertIn("Watch cycle: 1 (baseline)", text_out)

    def test_dev_rejects_invalid_watch_arguments(self):
        for bad_args in (
            ("dev", "--project", str(self.root), "--max-cycles", "0"),
            ("dev", "--project", str(self.root), "--interval", "-0.5", "--once"),
            ("dev", "--project", str(self.root), "--debounce", "-1", "--once"),
            ("dev", "--project", str(self.root), "--interval", "nan", "--once"),
        ):
            with self.subTest(args=bad_args):
                code, _, errors = self.invoke(*bad_args)
                self.assertEqual(code, EXIT_CONFIG)
                self.assertNotIn("Traceback", errors)

    def test_dev_max_cycles_and_keyboard_interrupt_exit_ok(self):
        code, output, errors = self.invoke(
            "dev", "--project", str(self.root), "--max-cycles", "2",
            "--interval", "0", "--debounce", "0", "--format", "json",
        )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(errors, "")
        document = json.loads(output)
        self.assertEqual(document["watch"]["cycle"], 1)

        import codeguard.watch as watch_module

        original_sleep = watch_module.time.sleep

        def raise_interrupt(_seconds: float) -> None:
            raise KeyboardInterrupt()

        watch_module.time.sleep = raise_interrupt
        try:
            code_int, _, err_int = self.invoke(
                "dev", "--project", str(self.root), "--interval", "0.01", "--debounce", "0"
            )
        finally:
            watch_module.time.sleep = original_sleep

        self.assertEqual(code_int, EXIT_OK)
        self.assertEqual(err_int, "")

    def test_staged_requires_git(self):
        code, _, errors = self.invoke("staged", "--project", str(self.root))
        self.assertEqual(code, EXIT_CONFIG)
        self.assertIn("Git repository", errors)

    @unittest.skipUnless(shutil.which("git"), "Git is required for this test")
    def test_git_detection_and_staged_count(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        nested = self.root / "folder"
        nested.mkdir()
        (nested / "hello.txt").write_text("synthetic fixture", encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(self.root), "add", "folder/hello.txt"], check=True
        )
        context = create_context(nested, staged=True)
        self.assertEqual(context.root, self.root)
        self.assertEqual(context.staged_paths, ("folder/hello.txt",))
        code, output, _ = self.invoke(
            "staged", "--project", str(nested), "--format", "json"
        )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(json.loads(output)["staged_file_count"], 1)
        self.assertEqual(json.loads(output)["findings"], [])

    def test_config_validation_and_fail_threshold(self):
        (self.root / "package.json").write_text("{}", encoding="utf-8")
        (self.root / ".klyvex.toml").write_text(
            '[codeguard]\nfail_on = "critical"\n', encoding="utf-8"
        )
        self.assertEqual(load_settings(self.root).fail_on, "critical")
        registry = ScannerRegistry()
        registry.register(Scanner("synthetic", lambda _: [synthetic_finding()]))
        code, output, _ = self.invoke(
            "ci", "--project", str(self.root), "--format", "json",
            registry=registry,
        )
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(json.loads(output)["finding_count"], 1)
        (self.root / ".klyvex.toml").write_text(
            '[codeguard]\nfail_on = "high"\n', encoding="utf-8"
        )
        code, _, _ = self.invoke("ci", "--project", str(self.root), registry=registry)
        self.assertEqual(code, EXIT_POLICY)

    def test_invalid_config_is_not_ignored(self):
        (self.root / ".klyvex.toml").write_text(
            '[codeguard]\nfail_on = "unknown"\n', encoding="utf-8"
        )
        code, _, errors = self.invoke("scan", "--project", str(self.root))
        self.assertEqual(code, EXIT_CONFIG)
        self.assertIn("fail_on", errors)
        (self.root / ".klyvex.toml").write_text("secret = 'x'\n", encoding="utf-8")
        with self.assertRaises(CodeGuardError):
            load_settings(self.root)

    def test_dangling_config_symlink_is_rejected(self):
        link = self.root / ".klyvex.toml"
        try:
            link.symlink_to(self.root / "missing-config.toml")
        except (OSError, NotImplementedError):
            self.skipTest("Symlink creation unavailable")
        self.assertTrue(link.is_symlink())
        self.assertFalse(link.exists())
        with self.assertRaisesRegex(CodeGuardError, "non-symlink"):
            load_settings(self.root)

    def test_no_secret_content_is_read_or_returned(self):
        secret = "test_secret_NEVER_PRINT"
        (self.root / ".env").write_text(f"SECRET={secret}", encoding="utf-8")
        code, output, errors = self.invoke(
            "scan", "--project", str(self.root), "--format", "json"
        )
        self.assertEqual(code, EXIT_OK)
        self.assertNotIn(secret, output + errors)

    def test_registry_rejects_duplicate_and_unredacted_value(self):
        registry = ScannerRegistry()
        registry.register(Scanner("example", lambda _: [synthetic_finding()]))
        with self.assertRaises(CodeGuardError):
            registry.register(Scanner("example", lambda _: []))
        finding = synthetic_finding()
        finding["evidence"] = [{
            "type": "fixture", "summary": "Synthetic", "value": "secret-like",
        }]
        with self.assertRaises(CodeGuardError):
            validate_finding(finding)

    def test_scanner_error_does_not_dump_exception(self):
        def bad(_):
            raise RuntimeError("SIMULATED_SECRET_SHOULD_NOT_LEAK")

        registry = ScannerRegistry()
        registry.register(Scanner("failure", bad))
        code, output, errors = self.invoke(
            "scan", "--project", str(self.root), registry=registry
        )
        self.assertEqual(code, 1)
        self.assertNotIn("SIMULATED_SECRET_SHOULD_NOT_LEAK", output + errors)

    def test_scanner_exceptions_are_sanitized(self):
        def fail_now(_):
            raise CodeGuardError("synthetic scanner diagnostic")

        def fail_during_iteration(_):
            yield synthetic_finding()
            raise CodeGuardError("synthetic scanner diagnostic")

        for scanner_name, callback in (
            ("eager", fail_now),
            ("lazy", fail_during_iteration),
        ):
            with self.subTest(scanner=scanner_name):
                registry = ScannerRegistry()
                registry.register(Scanner(scanner_name, callback))
                code, output, errors = self.invoke(
                    "scan", "--project", str(self.root), "--format", "json",
                    registry=registry,
                )
                self.assertEqual(code, EXIT_INTERNAL)
                self.assertEqual(output, "")
                self.assertNotIn("synthetic scanner diagnostic", errors)
                self.assertIn("scanner failed", errors)

    def test_invalid_finding_is_policy_config_error(self):
        registry = ScannerRegistry()
        registry.register(Scanner("bad-fixture", lambda _: [{"oops": True}]))
        code, _, errors = self.invoke("ci", "--project", str(self.root), registry=registry)
        self.assertEqual(code, EXIT_CONFIG)
        self.assertIn("incomplete Finding", errors)


    def test_redacted_evidence_value_is_replaced_before_output(self):
        finding = synthetic_finding()
        finding["evidence"] = [{
            "type": "fixture",
            "summary": "Synthetic credential evidence",
            "value": "token=synthetic-test-value",
            "redacted": True,
        }]
        cleaned = validate_finding(finding)
        rendered = json.dumps(cleaned, sort_keys=True)
        self.assertEqual(cleaned["evidence"][0]["value"], "<redacted>")
        self.assertNotIn("synthetic-test-value", rendered)

    def test_redacted_evidence_validates_original_value_type(self):
        for value in ({"nested": "fixture"}, ["fixture"], Path("fixture"),
                      float("nan"), float("inf"), -float("inf")):
            with self.subTest(value_type=type(value).__name__):
                finding = synthetic_finding()
                finding["evidence"] = [{
                    "type": "fixture",
                    "summary": "Synthetic only",
                    "value": value,
                    "redacted": True,
                }]
                with self.assertRaises(CodeGuardError):
                    validate_finding(finding)

        for value in (None, True, 3, 1.25, "synthetic-fixture"):
            with self.subTest(value_type=type(value).__name__):
                finding = synthetic_finding()
                finding["evidence"] = [{
                    "type": "fixture",
                    "summary": "Synthetic only",
                    "value": value,
                    "redacted": True,
                }]
                result = validate_finding(finding)
                self.assertEqual(result["evidence"][0]["value"], "<redacted>")

    def test_sensitive_text_and_metadata_are_rejected(self):
        finding = synthetic_finding()
        finding["title"] = "password=synthetic-test-value"
        with self.assertRaises(CodeGuardError):
            validate_finding(finding)

        finding = synthetic_finding()
        finding["metadata"] = {"api_key": "synthetic-test-value"}
        with self.assertRaises(CodeGuardError):
            validate_finding(finding)

    def test_sensitive_values_in_public_fields_are_rejected(self):
        marker = "password" + "=" + "synthetic-fixture-only"
        for field_name in (
            "finding_id", "rule_version", "title", "description",
            "category", "remediation",
        ):
            with self.subTest(field=field_name):
                finding = synthetic_finding()
                finding[field_name] = marker
                with self.assertRaises(CodeGuardError):
                    validate_finding(finding)

        for field_name in ("type", "summary"):
            with self.subTest(evidence_field=field_name):
                finding = synthetic_finding()
                finding["evidence"][0][field_name] = marker
                with self.assertRaises(CodeGuardError):
                    validate_finding(finding)

        finding = synthetic_finding()
        finding["location"] = {"path": marker}
        with self.assertRaises(CodeGuardError):
            validate_finding(finding)

        finding = synthetic_finding()
        finding["metadata"] = {"nested": {"notes": marker}}
        with self.assertRaises(CodeGuardError):
            validate_finding(finding)

    def test_invalid_json_numbers_and_timestamps_fail_closed(self):
        for created_at in (
            "2026-10-01 00:00:00+00:00",
            "2026-10-01T00:00:00",
            "2026-13-01T00:00:00Z",
        ):
            with self.subTest(created_at=created_at):
                finding = synthetic_finding()
                finding["created_at"] = created_at
                with self.assertRaises(CodeGuardError):
                    validate_finding(finding)

        for value in (float("nan"), float("inf")):
            finding = synthetic_finding()
            finding["metadata"] = {"measurement": value}
            with self.assertRaises(CodeGuardError):
                validate_finding(finding)

    def test_full_finding_shape_rejects_schema_drift(self):
        finding = synthetic_finding()
        finding["unexpected"] = True
        with self.assertRaises(CodeGuardError):
            validate_finding(finding)

        finding = synthetic_finding()
        finding["location"] = {"path": "safe.py", "line": 0}
        with self.assertRaises(CodeGuardError):
            validate_finding(finding)

        finding = synthetic_finding()
        finding["created_at"] = "not-a-date"
        with self.assertRaises(CodeGuardError):
            validate_finding(finding)

        finding = synthetic_finding()
        finding["metadata"] = {"path": Path("not-json-safe")}
        with self.assertRaises(CodeGuardError):
            validate_finding(finding)

    def test_terminal_controls_are_rejected_and_escaped(self):
        finding = synthetic_finding()
        finding["title"] = "safe\x1b[31mspoof"
        with self.assertRaises(CodeGuardError):
            validate_finding(finding)
        self.assertEqual(terminal_safe("line1\nline2\x1b"), "line1\\x0aline2\\x1b")

    def test_presentation_failure_is_sanitized(self):
        import codeguard.cli as cli_module

        original_present = cli_module.present

        def explode(*_args, **_kwargs):
            raise TypeError("SYNTHETIC_PRESENTATION_SECRET")

        cli_module.present = explode
        try:
            code, output, errors = self.invoke(
                "scan", "--project", str(self.root), "--format", "json"
            )
        finally:
            cli_module.present = original_present

        self.assertEqual(code, EXIT_INTERNAL)
        self.assertNotIn("SYNTHETIC_PRESENTATION_SECRET", output + errors)
        self.assertIn("scanner failed", errors)


if __name__ == "__main__":
    unittest.main()
