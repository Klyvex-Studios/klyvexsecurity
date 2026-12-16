"""Synthetic ZIP-packaged database filename checks (partial Issue #5)."""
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
class ZippedDatabaseFilenameTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    def invoke(self, root: Path, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_explicit_zip_suffixes_and_case_variants(self):
        for suffix in (".sql.zip", ".dump.zip", ".db.zip", ".sqlite.zip", ".sqlite3.zip"):
            for name in ("production" + suffix, "nested/PRODUCTION" + suffix.upper()):
                with self.subTest(name=name):
                    self.assertEqual(
                        _classify(name.encode()),
                        ("medium", "data-export-or-backup filename"),
                    )

    def test_fixture_exclusions_and_filename_boundaries(self):
        for suffix in (".sql.zip", ".dump.zip", ".db.zip", ".sqlite.zip", ".sqlite3.zip"):
            for name in (suffix, "sample" + suffix, "nested/fixture" + suffix,
                         "example" + suffix, "mock" + suffix):
                with self.subTest(name=name):
                    self.assertIsNone(_classify(name.encode()))
        for name in ("production.zip", "database.zip", "database.sql.zipx",
                     "database.sql.zip.old", "database.sqlx.zip",
                     "database.dbzip", "database.db.zip.tmp"):
            with self.subTest(name=name):
                self.assertIsNone(_classify(name.encode()))

    def test_staged_git_index_and_deterministic_redaction(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            names = ("production.sql.zip", "archive.dump.zip", "records.db.zip",
                     "snapshot.sqlite.zip", "snapshot.sqlite3.zip",
                     "sample.sql.zip", ".db.zip", "database.zip")
            for name in names:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *names)
            (root / "production.sql.zip").unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), 5)
            self.assertTrue(all(f["severity"] == "medium" for f in findings))
            self.assertTrue(all(f["confidence"] == "possible" for f in findings))
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))
            for command in ("scan", "staged"):
                with self.subTest(command=command):
                    status, output, errors = self.invoke(root, command)
                    self.assertEqual(status, EXIT_OK)
                    matches = [f for f in json.loads(output)["findings"]
                               if f["rule_id"] == "KLY-GIT-001"]
                    self.assertEqual(len(matches), 5)
                    self.assertEqual(output, self.invoke(root, command)[1])
                    for name in names:
                        self.assertNotIn(name, output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)

    def test_ci_policy_and_committed_vs_staged(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            (root / "release.db.zip").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", "release.db.zip")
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
                     "-qm", "synthetic ZIP database fixture")
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True), staged_only=True), []
            )
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(len(tracked), 1)
            self.assertEqual(tracked[0]["metadata"]["pattern"],
                             "data-export-or-backup filename")


if __name__ == "__main__":
    unittest.main()
