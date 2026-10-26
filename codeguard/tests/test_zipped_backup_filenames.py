"""Synthetic ZIP-packaged backup filename checks (partial Issue #5)."""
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
from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


@unittest.skipUnless(shutil.which("git"), "Git is required")
class ZippedBackupFilenameTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    def invoke(self, root: Path, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_explicit_backup_suffixes_and_case_variants(self):
        for suffix in (".bak.zip", ".backup.zip"):
            for name in ("production" + suffix, "nested/PRODUCTION" + suffix.upper()):
                with self.subTest(name=name):
                    self.assertEqual(
                        _classify(name.encode()),
                        ("medium", "data-export-or-backup filename"),
                    )

    def test_fixture_exclusions_and_suffix_boundaries(self):
        for suffix in (".bak.zip", ".backup.zip"):
            for name in (suffix, "sample" + suffix, "nested/fixture" + suffix,
                         "example" + suffix, "mock" + suffix, "synthetic" + suffix):
                with self.subTest(name=name):
                    self.assertIsNone(_classify(name.encode()))
        for name in ("production.zip", "production.bak.zipx",
                     "production.backup.zip.old", "production.bakzip",
                     "production.backupzip", "production.bak.zip.tmp"):
            with self.subTest(name=name):
                self.assertIsNone(_classify(name.encode()))

    def test_staged_index_and_deterministic_redaction(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            names = ("release.bak.zip", "archive.backup.zip", "sample.bak.zip",
                     ".bak.zip", "production.bak.zipx", "ordinary.zip")
            for name in names:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *names)
            (root / "release.bak.zip").unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), 2)
            self.assertTrue(all(f["severity"] == "medium" for f in findings))
            self.assertTrue(all(f["confidence"] == "possible" for f in findings))
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))
            for command in ("scan", "staged"):
                with self.subTest(command=command):
                    status, output, errors = self.invoke(root, command)
                    self.assertEqual(status, EXIT_OK)
                    matches = [f for f in json.loads(output)["findings"]
                               if f["rule_id"] == "KLY-GIT-001"]
                    self.assertEqual(len(matches), 2)
                    self.assertEqual(output, self.invoke(root, command)[1])
                    for name in names:
                        self.assertNotIn(name, output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)

    def test_ci_threshold_and_committed_vs_staged(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            (root / "release.backup.zip").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", "release.backup.zip")
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "medium"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_POLICY)
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "high"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_OK)
            self.git(root, "-c", "user.name=Fixture", "-c",
                     "user.email=fixture@example.invalid", "commit",
                     "-qm", "synthetic ZIP backup fixture")
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True), staged_only=True), []
            )
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(len(tracked), 1)
            self.assertEqual(tracked[0]["metadata"]["pattern"],
                             "data-export-or-backup filename")


if __name__ == "__main__":
    unittest.main()
