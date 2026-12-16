"""Synthetic Git metadata scanner checks; no production credential fixtures."""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.cli import EXIT_OK, EXIT_POLICY, main
from codeguard.core import ScannerRegistry, create_context
from codeguard.scanners.git_paths import run_git_path_checks, scanner


@unittest.skipUnless(shutil.which("git"), "Git is required")
class GitPathScannerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], check=True,
                              capture_output=True)

    def invoke(self, command):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main([command, "--project", str(self.root), "--format", "json"])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_tracked_artifact_does_not_leak_path_or_contents(self):
        marker = "SYNTHETIC_UNPRINTABLE_CONTENT_MARKER"
        (self.root / ".env.production").write_text(marker, encoding="utf-8")
        (self.root / ".env.example").write_text("PLACEHOLDER=yes", encoding="utf-8")
        self.git("add", ".env.production", ".env.example")
        code, output, errors = self.invoke("scan")
        self.assertEqual(code, EXIT_OK)
        data = json.loads(output)
        self.assertEqual(data["finding_count"], 2)
        finding = next(item for item in data["findings"] if item["rule_id"] == "KLY-GIT-001")
        self.assertEqual(finding["rule_id"], "KLY-GIT-001")
        self.assertEqual(finding["confidence"], "possible")
        self.assertEqual(finding["severity"], "high")
        self.assertEqual(len(finding["metadata"]["path_sha256"]), 64)
        self.assertNotIn(marker, output + errors)
        self.assertNotIn(".env.production", output + errors)
        self.assertEqual(output, self.invoke("scan")[1])
        code, _, _ = self.invoke("ci")
        self.assertEqual(code, EXIT_POLICY)

    def test_empty_staged_index_does_not_scan_tracked_files(self):
        (self.root / ".env").write_text("SYNTHETIC_ONLY", encoding="utf-8")
        self.git("add", ".env")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "fixture baseline")
        context = create_context(self.root, staged=True)
        self.assertEqual(context.staged_paths, ())
        self.assertEqual(run_git_path_checks(context, staged_only=True), [])
        code, output, _ = self.invoke("staged")
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(json.loads(output)["findings"], [])
        self.assertEqual(len(run_git_path_checks(context)), 1)

    def test_staged_only_uses_index_metadata(self):
        (self.root / ".env.testing").write_text("SYNTHETIC_ONLY", encoding="utf-8")
        self.git("add", ".env.testing")
        (self.root / ".env.testing").unlink()
        context = create_context(self.root, staged=True)
        registry = ScannerRegistry()
        registry.register(scanner(staged_only=True))
        findings = registry.collect(context)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        code, output, _ = self.invoke("staged")
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(json.loads(output)["finding_count"], 1)

    def test_safe_examples_and_readme_do_not_trigger(self):
        (self.root / ".env.example").write_text("DUMMY=yes", encoding="utf-8")
        (self.root / "README.md").write_text("Synthetic only", encoding="utf-8")
        self.git("add", ".env.example", "README.md")
        self.assertEqual(run_git_path_checks(create_context(self.root)), [])
        code, output, _ = self.invoke("scan")
        self.assertEqual(code, EXIT_OK)
        self.assertEqual([item["rule_id"] for item in json.loads(output)["findings"]], ["KLY-GIT-002"])

    def test_backup_and_log_patterns_have_lower_confidence(self):
        for name in ("fixture.sql", "fixture.log"):
            (self.root / name).write_text("synthetic", encoding="utf-8")
        self.git("add", "fixture.sql", "fixture.log")
        data = run_git_path_checks(create_context(self.root))
        self.assertEqual({item["severity"] for item in data}, {"medium", "low"})
        self.assertTrue(all(item["confidence"] == "possible" for item in data))


    def test_nested_mixed_case_sensitive_paths_never_leave_json(self):
        # Git paths can contain nested components and mixed-case extensions.
        # The scanner must still classify by basename and emit only digests.
        nested = self.root / "nested"
        nested.mkdir()
        candidates = (".ENV.Production", "id_ed25519")
        for name in candidates:
            (nested / name).write_text("SYNTHETIC_ONLY_NO_REAL_KEYS", encoding="utf-8")
        self.git("add", *(f"nested/{name}" for name in candidates))
        code, output, errors = self.invoke("scan")
        self.assertEqual(code, EXIT_OK)
        # Future advisory rules may add independent low-severity findings.
        # This regression only asserts Git-path privacy and classification.
        findings = [
            f for f in json.loads(output)["findings"]
            if f["rule_id"] == "KLY-GIT-001"
        ]
        self.assertEqual(len(findings), 2)
        self.assertEqual({f["severity"] for f in findings}, {"high"})
        self.assertEqual(len({f["metadata"]["path_sha256"] for f in findings}), 2)
        for name in candidates:
            self.assertNotIn(name, output + errors)
        self.assertNotIn("SYNTHETIC_ONLY_NO_REAL_KEYS", output + errors)

    def test_filename_boundary_false_positive_matrix(self):
        # A bounded synthetic matrix: these are classification expectations,
        # not an estimate of the false-positive rate on real repositories.
        from codeguard.scanners.git_paths import _classify

        safe = (
            ".env.example", ".env.sample", ".env.template", ".env.dist",
            ".env.sample.local", ".env.template.dev", ".env.example.production",
            ".env.production.example", ".env.local.sample",
            ".env.production.template.local", ".env.prod.dist",
            "service.env.example", "config.json", "README.md",
            "fixture.sql.example", "app.log.sample",
        )
        candidates = {
            ".env": "high",
            ".env.production": "high",
            ".env.examplex": "high",
            ".env.samplex": "high",
            ".env.production.examplex": "high",
            ".env.local.sampled": "high",
            "id_rsa": "high",
            "id_ed25519": "high",
            "db.sql": "medium",
            "db.sql.gz": "medium",
            "debug.log": "low",
        }
        self.assertEqual(len(safe), 16)
        self.assertEqual(len(candidates), 11)
        for name in safe:
            with self.subTest(safe=name):
                self.assertIsNone(_classify(("fixtures/" + name).encode("utf-8")))
        for name, severity in candidates.items():
            with self.subTest(candidate=name):
                classification = _classify(("fixtures/" + name).encode("utf-8"))
                self.assertIsNotNone(classification)
                self.assertEqual(classification[0], severity)

    def test_sample_boundaries_through_cli(self):
        samples = (
            ".env.example", ".env.sample.local", ".env.template.dev",
            ".env.production.example", ".env.local.sample",
            ".env.production.template.local", ".env.prod.dist",
        )
        live = (".env.examplex", ".env.production.examplex", ".env.local.sampled")
        for name in samples + live:
            (self.root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
        self.git("add", *samples, *live)
        code, output, errors = self.invoke("scan")
        self.assertEqual(code, EXIT_OK)
        findings = json.loads(output)["findings"]
        self.assertEqual(len(findings), len(live) + 1)  # Includes ignore-policy advisory.
        filename_findings = [item for item in findings if item["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(filename_findings), len(live))
        self.assertTrue(all(item["severity"] == "high" for item in filename_findings))
        for name in samples + live:
            self.assertNotIn(name, output + errors)
        self.assertEqual(output, self.invoke("scan")[1])


    def test_sensitive_artifact_filename_matrix(self):
        from codeguard.scanners.git_paths import _classify

        safe = (
            "bundle.zip", "frontend.tar.gz", "public.crt",
            "certificate.pem", "README.csv", "public.key.example",
            "fixtures.sqlite.example", "backup.zip.sample",
        )
        candidates = {
            "db.sqlite": "medium",
            "data.sqlite3": "medium",
            "customer-export.csv": "medium",
            "employee_roster.csv": "medium",
            "db-backup.zip": "medium",
            "db_export.tgz": "medium",
            "deployment.key": "high",
            "client.p12": "high",
            "bundle.pfx": "high",
        }
        for name in safe:
            with self.subTest(safe=name):
                self.assertIsNone(_classify(("fixtures/" + name).encode("utf-8")))
        for name, severity in candidates.items():
            with self.subTest(candidate=name):
                result = _classify(("fixtures/" + name).encode("utf-8"))
                self.assertIsNotNone(result)
                self.assertEqual(result[0], severity)

    def test_sensitive_artifact_cli_privacy_and_determinism(self):
        candidates = ("db.sqlite", "customer-export.csv", "db-backup.zip", "client.p12")
        for name in candidates:
            (self.root / name).write_text("SYNTHETIC_FIXTURE_ONLY", encoding="utf-8")
        self.git("add", *candidates)
        code, output, errors = self.invoke("scan")
        self.assertEqual(code, EXIT_OK)
        data = json.loads(output)
        findings = [item for item in data["findings"] if item["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(findings), len(candidates))
        self.assertTrue(all(item["confidence"] == "possible" for item in findings))
        for name in candidates:
            self.assertNotIn(name, output + errors)
        self.assertNotIn("SYNTHETIC_FIXTURE_ONLY", output + errors)
        self.assertEqual(output, self.invoke("scan")[1])


    def test_sensitive_artifact_staged_only_redacts_path(self):
        nested = self.root / "nested"
        nested.mkdir()
        path = nested / "client.p12"
        path.write_text("SYNTHETIC_STAGED_CONTENT", encoding="utf-8")
        self.git("add", "nested/client.p12")
        code, output, errors = self.invoke("staged")
        self.assertEqual(code, EXIT_OK)
        findings = [f for f in json.loads(output)["findings"] if f["rule_id"] == "KLY-GIT-001"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertNotIn("nested/client.p12", output + errors)
        self.assertNotIn("SYNTHETIC_STAGED_CONTENT", output + errors)


if __name__ == "__main__":
    unittest.main()
