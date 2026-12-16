"""Synthetic non-gzip compressed SQLite Git-filename regressions (Issue #5 partial)."""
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
class CompressedSqliteOtherFormatsTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    def invoke(self, root: Path, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main([command, "--project", str(root), "--format", "json"])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_exact_suffixes_and_fixture_boundaries(self):
        for algorithm in ("xz", "bz2", "zst"):
            for extension in ("db", "sqlite", "sqlite3"):
                with self.subTest(algorithm=algorithm, extension=extension):
                    self.assertEqual(
                        _classify(f"nested/PROD.{extension.upper()}.{algorithm.upper()}".encode()),
                        ("medium", "data-export-or-backup filename"),
                    )
                    self.assertEqual(
                        _classify(f"test.{extension}.{algorithm}".encode()),
                        ("medium", "data-export-or-backup filename"),
                    )
                    for prefix in ("sample", "fixture", "example", "synthetic", "dummy"):
                        self.assertIsNone(
                            _classify(f"{prefix}.{extension}.{algorithm}".encode())
                        )
                    self.assertIsNone(_classify(f".{extension}.{algorithm}".encode()))
                    self.assertIsNone(_classify(f"prod.{extension}.{algorithm}.tmp".encode()))
        for name in ("prod.db.lz4", "prod.sqlite.tar.xz", "readme.xz", "prod.db.xz.example"):
            with self.subTest(negative=name):
                self.assertIsNone(_classify(name.encode()))

    def test_staged_deleted_worktree_file_has_only_redacted_metadata(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            (root / "nested").mkdir()
            path = "nested/prod.sqlite3.zst"
            marker = "SYNTHETIC_NOT_A_REAL_DATABASE"
            (root / path).write_text(marker, encoding="utf-8")
            self.git(root, "add", "--", path)
            (root / path).unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))
            self.assertEqual(findings[0]["confidence"], "possible")
            self.assertEqual(findings[0]["severity"], "medium")
            self.assertEqual(
                findings[0]["metadata"]["path_sha256"],
                hashlib.sha256(path.encode()).hexdigest(),
            )
            output = json.dumps(findings, sort_keys=True)
            self.assertNotIn(path, output)
            self.assertNotIn(marker, output)

    def test_scan_staged_ci_and_policy_thresholds(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            names = (
                "prod.db.xz", "prod.sqlite.bz2", "prod.sqlite3.zst",
                "fixture.db.xz", "example.sqlite.bz2", "readme.xz",
            )
            for name in names:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *names)
            for command in ("scan", "staged", "ci"):
                with self.subTest(command=command):
                    code, output, errors = self.invoke(root, command)
                    self.assertEqual(code, EXIT_OK)
                    findings = [
                        item for item in json.loads(output)["findings"]
                        if item["rule_id"] == "KLY-GIT-001"
                    ]
                    self.assertEqual(len(findings), 3)
                    self.assertTrue(all(
                        item["severity"] == "medium" and item["confidence"] == "possible"
                        for item in findings
                    ))
                    self.assertEqual(output, self.invoke(root, command)[1])
                    for name in names:
                        self.assertNotIn(name, output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "medium"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_POLICY)
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "critical"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_OK)

    def test_committed_file_is_not_newly_staged(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            (root / "snapshot.sqlite.xz").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", "snapshot.sqlite.xz")
            self.git(
                root, "-c", "user.name=Fixture", "-c",
                "user.email=fixture@example.invalid", "commit", "-qm",
                "synthetic compressed SQLite fixture",
            )
            context = create_context(root, staged=True)
            self.assertEqual(run_git_path_checks(context, staged_only=True), [])
            self.assertEqual(len(run_git_path_checks(context)), 1)


if __name__ == "__main__":
    unittest.main()
