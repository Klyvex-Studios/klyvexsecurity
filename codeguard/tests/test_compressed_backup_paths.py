"""Synthetic regression tests for compressed backup filename cues (Issue #5)."""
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


class CompressedBackupFilenameTests(unittest.TestCase):
    def test_conventional_compressed_backup_suffixes(self):
        for kind in ("bak", "backup"):
            for compression in ("gz", "xz", "bz2", "zst", "zstd"):
                name = f"db.{kind}.{compression}"
                with self.subTest(name=name):
                    self.assertEqual(
                        _classify(name.encode()),
                        ("medium", "data-export-or-backup filename"),
                    )
        for name in ("nested/USER.BAK.GZ", "prod.backup.zstd",
                     "test_users.bak.xz", "db.bak.zip"):
            with self.subTest(name=name):
                self.assertEqual(
                    _classify(name.encode()),
                    ("medium", "data-export-or-backup filename"),
                )

    def test_extension_only_fixtures_and_unsupported_suffixes(self):
        safe = (
            ".bak.gz", ".backup.xz", ".bak.zstd",
            "sample.bak.gz", "example-user.backup.zstd",
            "fixture_data.bak.xz", "dummy.backup.zst",
            "synthetic_data.bak.bz2", "mock_data.backup.gz",
            "user.bak.gzip", "user.backup.gz.sample",
            "user.backup.gz.tmp", "user.bak.zstdx",
        )
        for name in safe:
            with self.subTest(name=name):
                self.assertIsNone(_classify(name.encode()))
        self.assertEqual(
            _classify(b"users.bak"),
            ("medium", "data-export-or-backup filename"),
        )
        self.assertEqual(
            _classify(b"db.sql.gz"),
            ("medium", "data-export-or-backup filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git is required")
class CompressedBackupGitTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(
            ["git", "-C", str(root), *args], check=True, capture_output=True
        )

    def invoke(self, root: Path, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_staged_git_index_and_redacted_deterministic_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            candidates = ("db.bak.gz", "prod.backup.zstd", "test_users.bak.xz")
            safe = ("sample.bak.gz", "fixture_data.backup.bz2")
            for name in candidates + safe:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *candidates, *safe)
            (root / candidates[0]).unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), 3)
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))
            self.assertTrue(all(
                f["severity"] == "medium" and f["confidence"] == "possible"
                for f in findings
            ))
            for command in ("scan", "staged"):
                status, output, errors = self.invoke(root, command)
                self.assertEqual(status, EXIT_OK)
                selected = [
                    f for f in json.loads(output)["findings"]
                    if f["rule_id"] == "KLY-GIT-001"
                ]
                self.assertEqual(len(selected), 3)
                self.assertEqual(output, self.invoke(root, command)[1])
                for name in candidates + safe:
                    self.assertNotIn(name, output + errors)
                self.assertNotIn("SYNTHETIC_ONLY", output + errors)

    def test_ci_policy_and_committed_vs_staged_separation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            name = "db.bak.gz"
            (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", name)
            config = root / ".klyvex.toml"
            config.write_text('[codeguard]\\nfail_on = "medium"\\n', encoding="utf-8")
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_POLICY)
            config.write_text('[codeguard]\\nfail_on = "high"\\n', encoding="utf-8")
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_OK)
            self.git(
                root, "-c", "user.name=Fixture", "-c",
                "user.email=fixture@example.invalid", "commit", "-qm",
                "synthetic compressed backup fixture",
            )
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True), staged_only=True),
                [],
            )
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(len(tracked), 1)
            self.assertEqual(
                tracked[0]["metadata"]["pattern"], "data-export-or-backup filename"
            )


if __name__ == "__main__":
    unittest.main()
