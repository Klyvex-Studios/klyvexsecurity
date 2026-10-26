"""Synthetic Zstandard tar archive filename regression tests (Issue #5)."""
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


class ZstdTarFilenameTests(unittest.TestCase):
    def test_zstandard_tarball_review_cues(self):
        for name in (
            "prod_backup.tar.zstd",
            "prod_backup.tzst",
            "test_prod_export.tar.zstd",
            "test_prod_export.tzst",
            "BACKUP.TAR.ZSTD",
            "backup.tar.zst",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    _classify(name.encode()),
                    ("medium", "potential-backup-archive filename"),
                )

    def test_whole_token_and_fixture_boundaries(self):
        for name in (
            "source.tar.zstd",
            "source.tzst",
            "mybackup.tar.zstd",
            "backup.tar.zstdx",
            "backup.tzst.tmp",
            "sample_backup.tar.zstd",
            "example_export.tzst",
            "fixture_backup.tar.zstd",
            "synthetic_backup.tzst",
            "test_backup.tar.zstd",
            ".tar.zstd",
            ".tzst",
        ):
            with self.subTest(name=name):
                self.assertIsNone(_classify(name.encode()))
        self.assertEqual(
            _classify(b"prod_test_backup.tzst"),
            ("medium", "potential-backup-archive filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git is required")
class ZstdTarGitTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(
            ["git", "-C", str(root), *args], check=True, capture_output=True
        )

    def invoke(self, root: Path, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_staged_git_index_and_deterministic_redacted_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            candidates = ("prod_backup.tar.zstd", "test_prod_export.tzst")
            safe = ("sample_backup.tar.zstd", "source.tzst")
            for name in candidates + safe:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *candidates, *safe)
            (root / candidates[0]).unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), 2)
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))
            self.assertTrue(all(
                f["severity"] == "medium"
                and f["confidence"] == "possible"
                and f["metadata"]["pattern"] == "potential-backup-archive filename"
                for f in findings
            ))
            for command in ("scan", "staged"):
                status, output, errors = self.invoke(root, command)
                self.assertEqual(status, EXIT_OK)
                selected = [
                    f for f in json.loads(output)["findings"]
                    if f["rule_id"] == "KLY-GIT-001"
                ]
                self.assertEqual(len(selected), 2)
                self.assertEqual(output, self.invoke(root, command)[1])
                for name in candidates + safe:
                    self.assertNotIn(name, output + errors)
                self.assertNotIn("SYNTHETIC_ONLY", output + errors)

    def test_ci_threshold_and_tracked_staged_separation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            name = "prod_backup.tar.zstd"
            (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", name)
            config = root / ".klyvex.toml"
            config.write_text('[codeguard]\nfail_on = "medium"\n', encoding="utf-8")
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_POLICY)
            config.write_text('[codeguard]\nfail_on = "high"\n', encoding="utf-8")
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_OK)
            self.git(
                root, "-c", "user.name=Fixture", "-c",
                "user.email=fixture@example.invalid", "commit", "-qm",
                "synthetic zstd tar archive fixture",
            )
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True), staged_only=True),
                [],
            )
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(len(tracked), 1)
            self.assertEqual(
                tracked[0]["metadata"]["pattern"], "potential-backup-archive filename"
            )


if __name__ == "__main__":
    unittest.main()
