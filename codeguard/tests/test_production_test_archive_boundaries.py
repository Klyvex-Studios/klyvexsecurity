"""Synthetic regression tests for production-labelled test backup archives (Issue #5)."""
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


class ProductionTestArchiveBoundaryTests(unittest.TestCase):
    def test_explicit_production_overrides_ambiguous_test_archive_labels(self):
        candidates = (
            "prod_users_test_backup.zip",
            "test-prod-users-export.tar.gz",
            "live_tests_dump.7z",
            "production_test_backups.tgz",
            "prod_tests_export.tar.xz",
            "live_test_dump.tar.bz2",
            "production_test_export.tar.zst",
            "production_test_backup.tar",
            "nested/PROD_USERS_TEST_BACKUP.ZIP",
        )
        for name in candidates:
            with self.subTest(name=name):
                self.assertEqual(
                    _classify(name.encode()),
                    ("medium", "potential-backup-archive filename"),
                )

    def test_strong_fixtures_and_nonproduction_test_stay_excluded(self):
        safe = (
            "test_users_backup.zip",
            "tests_dump.tar.gz",
            "prod_users_sample_backup.zip",
            "live_fixture_dump.tar.gz",
            "prod_testing_backup.zip",
            "production_mock_export.tgz",
            "prod_synthetic_dump.tar.xz",
            "live_fake_backup.7z",
            "product_test_backup.zip",
            "prod_test_rollback.zip",
            "production_test_backup.txt",
        )
        for name in safe:
            with self.subTest(name=name):
                self.assertIsNone(_classify(name.encode()))
        self.assertEqual(
            _classify(b"backup-prod-users.zip"),
            ("medium", "potential-backup-archive filename"),
        )
        self.assertEqual(
            _classify(b"prod_users_test_export.csv"),
            ("medium", "potential-personal-data-export filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git is required")
class ProductionTestArchiveGitTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    def invoke(self, root: Path, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_staged_index_and_deterministic_redacted_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            candidates = (
                "prod_users_test_backup.zip",
                "test-prod-users-export.tar.gz",
                "live_tests_dump.7z",
            )
            safe = ("test_users_backup.zip", "prod_users_sample_backup.zip")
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

    def test_ci_threshold_and_committed_vs_staged_behavior(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            name = "prod_users_test_backup.zip"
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
                "synthetic production-test backup fixture",
            )
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True), staged_only=True),
                [],
            )
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(len(tracked), 1)
            self.assertEqual(
                tracked[0]["metadata"]["pattern"],
                "potential-backup-archive filename",
            )


if __name__ == "__main__":
    unittest.main()
