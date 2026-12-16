"""Synthetic uncompressed logrotate filename checks (partial Issue #5)."""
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
class RotatedPlainLogFilenameTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    def invoke(self, root: Path, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_numeric_plain_log_rotations_and_case(self):
        for name in ("access.log.0", "access.log.1", "audit.log.42",
                     "trace.log.999", "nested/ACCESS.LOG.7",
                     "backup.log.12"):
            with self.subTest(name=name):
                self.assertEqual(
                    _classify(name.encode()), ("low", "rotated-log filename")
                )

    def test_fixture_and_number_boundaries(self):
        for name in (".log.1", "sample.log.1", "fixture.log.2",
                     "nested/mock.log.3", "synthetic.log.4",
                     "example.log.999", "access.log.01",
                     "access.log.000", "access.log.1000",
                     "access.log.-1", "access.log.1a",
                     "access.log.1.old", "access.log.2026-10-26",
                     "access.log.1.tmp", "access.log1", "access.1",
                     "notes.1", "access.log.1.sample"):
            with self.subTest(name=name):
                self.assertIsNone(_classify(name.encode()))
        self.assertEqual(_classify(b"access.log"), ("low", "log filename"))
        self.assertEqual(
            _classify(b"access.log.1.gz"), ("low", "compressed-log filename")
        )
        self.assertEqual(
            _classify(b"backup.log.zip"),
            ("medium", "potential-backup-archive filename"),
        )

    def test_staged_index_deterministic_redacted_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            names = ("access.log.1", "audit.log.0", "trace.log.999",
                     "nested.log.42", "sample.log.1", ".log.1",
                     "error.log.01", "error.log.1000",
                     "request.log.1.old")
            for name in names:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *names)
            (root / "access.log.1").unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), 4)
            self.assertTrue(all(f["severity"] == "low" for f in findings))
            self.assertTrue(all(f["confidence"] == "possible" for f in findings))
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))
            for command in ("scan", "staged"):
                with self.subTest(command=command):
                    status, output, errors = self.invoke(root, command)
                    self.assertEqual(status, EXIT_OK)
                    matches = [f for f in json.loads(output)["findings"]
                               if f["rule_id"] == "KLY-GIT-001"]
                    self.assertEqual(len(matches), 4)
                    self.assertEqual(output, self.invoke(root, command)[1])
                    for name in names:
                        self.assertNotIn(name, output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)

    def test_ci_policy_and_committed_staged_separation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            (root / "access.log.1").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", "access.log.1")
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "low"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_POLICY)
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "medium"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_OK)
            self.git(root, "-c", "user.name=Fixture", "-c",
                     "user.email=fixture@example.invalid", "commit",
                     "-qm", "synthetic rotated plain log fixture")
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True), staged_only=True), []
            )
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(len(tracked), 1)
            self.assertEqual(tracked[0]["metadata"]["pattern"],
                             "rotated-log filename")


if __name__ == "__main__":
    unittest.main()
