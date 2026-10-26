"""Synthetic gzip-compressed SQLite Git-filename regressions (Issue #5 partial)."""
from __future__ import annotations

import contextlib
import hashlib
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
class CompressedSqliteGzipTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    def invoke(self, root: Path, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main([command, "--project", str(root), "--format", "json"])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_exact_suffixes_and_false_positive_boundaries(self):
        positives = (
            "prod.db.gz", "backup.sqlite.gz", "users.sqlite3.gz",
            "nested/PROD.DB.GZ", "nested/PROD.SQLITE3.GZ",
            "test.db.gz", "prod-sampled.sqlite.gz",
        )
        negatives = (
            ".db.gz", ".sqlite.gz", ".sqlite3.gz",
            "sample.db.gz", "example.sqlite.gz", "prod-fixture.sqlite3.gz",
            "synthetic.db.gz", "template.sqlite.gz", "dummy.sqlite3.gz",
            "prod.db.gz.example", "prod.sqlite.gz.tmp",
            "prod.sqlite3.gz.md", "prod.db.gzip", "prod.db.lz4",
            "readme.gz", "frontend.tar.gz", "database.sqlite3",
        )
        for name in positives:
            with self.subTest(positive=name):
                self.assertEqual(
                    _classify(name.encode()),
                    ("medium", "data-export-or-backup filename"),
                )
        for name in negatives:
            with self.subTest(negative=name):
                # Existing uncompressed SQLite rules are tested elsewhere.
                if name == "database.sqlite3":
                    self.assertEqual(
                        _classify(name.encode()),
                        ("medium", "data-export-or-backup filename"),
                    )
                else:
                    self.assertIsNone(_classify(name.encode()))

    def test_staged_index_after_worktree_deletion_is_redacted(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            (root / "nested").mkdir()
            path = "nested/prod.sqlite3.gz"
            marker = "SYNTHETIC_NO_REAL_SQLITE_DATA"
            (root / path).write_text(marker, encoding="utf-8")
            self.git(root, "add", "--", path)
            (root / path).unlink()
            findings = run_git_path_checks(create_context(root, staged=True), staged_only=True)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings, run_git_path_checks(create_context(root, staged=True), staged_only=True))
            self.assertEqual(findings[0]["confidence"], "possible")
            self.assertEqual(findings[0]["severity"], "medium")
            self.assertEqual(
                findings[0]["metadata"]["path_sha256"],
                hashlib.sha256(path.encode()).hexdigest(),
            )
            rendered = json.dumps(findings, sort_keys=True)
            self.assertNotIn(path, rendered)
            self.assertNotIn(marker, rendered)

    def test_cli_scan_staged_ci_redaction_and_policy_thresholds(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            names = (
                "prod.db.gz", "backup.sqlite.gz", "users.sqlite3.gz",
                "sample.db.gz", "fixture.sqlite3.gz", "readme.gz",
            )
            for name in names:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *names)
            for command in ("scan", "staged", "ci"):
                with self.subTest(command=command):
                    code, output, errors = self.invoke(root, command)
                    self.assertEqual(code, EXIT_OK)
                    findings = [
                        f for f in json.loads(output)["findings"]
                        if f["rule_id"] == "KLY-GIT-001"
                    ]
                    self.assertEqual(len(findings), 3)
                    self.assertTrue(all(
                        f["severity"] == "medium" and f["confidence"] == "possible"
                        for f in findings
                    ))
                    self.assertEqual(output, self.invoke(root, command)[1])
                    for name in names:
                        self.assertNotIn(name, output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "medium"\n', encoding="utf-8",
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_POLICY)
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "critical"\n', encoding="utf-8",
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_OK)

    def test_committed_artifact_is_not_newly_staged(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            (root / "snapshot.db.gz").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", "snapshot.db.gz")
            self.git(
                root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "commit", "-qm", "synthetic gzip SQLite fixture",
            )
            context = create_context(root, staged=True)
            self.assertEqual(run_git_path_checks(context, staged_only=True), [])
            self.assertEqual(len(run_git_path_checks(context)), 1)


if __name__ == "__main__":
    unittest.main()
