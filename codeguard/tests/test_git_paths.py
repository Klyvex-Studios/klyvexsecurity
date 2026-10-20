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
        self.assertEqual(data["finding_count"], 1)
        finding = data["findings"][0]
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
        self.assertEqual(json.loads(output)["finding_count"], 0)

    def test_backup_and_log_patterns_have_lower_confidence(self):
        for name in ("fixture.sql", "fixture.log"):
            (self.root / name).write_text("synthetic", encoding="utf-8")
        self.git("add", "fixture.sql", "fixture.log")
        data = run_git_path_checks(create_context(self.root))
        self.assertEqual({item["severity"] for item in data}, {"medium", "low"})
        self.assertTrue(all(item["confidence"] == "possible" for item in data))


if __name__ == "__main__":
    unittest.main()
