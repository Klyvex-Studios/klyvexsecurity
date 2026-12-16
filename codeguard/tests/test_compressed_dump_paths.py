"""Synthetic compressed database-export filename regression tests (Issue #5)."""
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
class CompressedDumpPathTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(
            ["git", "-C", str(root), *args],
            check=True, capture_output=True,
        )

    def invoke(self, root: Path, command: str):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = main([command, "--project", str(root), "--format", "json"])
        return status, out.getvalue(), err.getvalue()

    def test_exact_compressed_dump_suffixes_and_near_misses(self):
        positives = (
            "prod.sql.gz", "backup.sql.xz", "prod.sql.bz2", "snapshot.sql.zst",
            "db.dump.gz", "db.dump.xz", "db.dump.bz2", "db.dump.zst",
            "nested/PROD.SQL.ZST", "nested/PROD.DUMP.BZ2",
            "test.sql.gz", "test.sql.xz", "prod-sampled.dump.zst",
        )
        negatives = (
            "db.sql.xz.example", "db.sql.xz.sample",
            "db.sql.xz.tmp", "db.sql.zst.md", "db.dump.gz.template",
            "db.dump.bz2.example", "db.dump.bz2.tmp",
            "sample.sql.gz", "example.sql.xz", "sample.prod.sql.bz2", "prod-fixture.sql.zst",
            "synthetic.dump.gz", "mock.dump.xz", "template.dump.bz2",
            "dummy.dump.zst", ".sql.gz", ".sql.zst", ".dump.zst",
            "frontend.tar.xz", "notes.xz", "dump.gz", "README.md",
        )
        for path in positives:
            with self.subTest(positive=path):
                self.assertEqual(
                    _classify(path.encode("utf-8")),
                    ("medium", "data-export-or-backup filename"),
                )
        for path in negatives:
            with self.subTest(negative=path):
                self.assertIsNone(_classify(path.encode("utf-8")))

    def test_staged_index_survives_worktree_deletion_without_path_leak(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            (root / "nested").mkdir()
            path = "nested/staging.dump.bz2"
            marker = "SYNTHETIC_NO_REAL_DATABASE_DATA"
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
            encoded = json.dumps(findings, sort_keys=True)
            self.assertNotIn(path, encoded)
            self.assertNotIn(marker, encoded)

    def test_cli_determinism_redaction_and_ci_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            names = (
                "prod.sql.gz", "prod.sql.xz", "snapshot.dump.zst", "archive.dump.bz2",
                "sample.sql.gz", "sample.sql.xz", "fixture.dump.zst", "frontend.tar.xz",
            )
            for name in names:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *names)
            for command, expected in (
                ("scan", EXIT_OK), ("staged", EXIT_OK), ("ci", EXIT_OK),
            ):
                with self.subTest(command=command):
                    status, output, errors = self.invoke(root, command)
                    self.assertEqual(status, expected)
                    findings = [
                        item for item in json.loads(output)["findings"]
                        if item["rule_id"] == "KLY-GIT-001"
                    ]
                    self.assertEqual(len(findings), 4)
                    self.assertTrue(all(item["confidence"] == "possible"
                                        and item["severity"] == "medium"
                                        for item in findings))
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

    def test_committed_dump_is_not_newly_staged(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            path = "snapshot.dump.xz"
            (root / path).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", path)
            self.git(root, "-c", "user.name=Fixture",
                     "-c", "user.email=fixture@example.invalid",
                     "commit", "-qm", "synthetic dump fixture")
            context = create_context(root, staged=True)
            self.assertEqual(run_git_path_checks(context, staged_only=True), [])
            findings = run_git_path_checks(context)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["confidence"], "possible")


if __name__ == "__main__":
    unittest.main()
