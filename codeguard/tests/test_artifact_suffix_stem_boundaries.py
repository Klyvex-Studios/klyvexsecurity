"""Synthetic generic data/log filename stem-boundary regressions (Issue #5)."""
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
class ArtifactSuffixStemBoundaryTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    def invoke(self, root: Path, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_bare_extensions_and_near_misses_are_not_artifact_cues(self):
        suffixes = (".sql", ".dump", ".bak", ".backup",
                    ".db", ".sqlite", ".sqlite3", ".log") + tuple(
            db + sidecar
            for db in (".db", ".sqlite", ".sqlite3")
            for sidecar in ("-wal", "-shm", "-journal")
        )
        for suffix in suffixes:
            for path in ("nested/" + suffix, "nested/" + suffix.upper()):
                with self.subTest(path=path):
                    self.assertIsNone(_classify(path.encode()))
        for path in ("data.sqlx", "archive.dump.old", "report.bak.tmp",
                     "snapshot.backupx", "store.dbx", "store.sql.old",
                     "notes.logx", "notes.log.example"):
            with self.subTest(near_miss=path):
                self.assertIsNone(_classify(path.encode()))

    def test_nonempty_stems_and_existing_special_cases_remain_detected(self):
        candidates = {
            "prod.sql": ("medium", "data-export-or-backup filename"),
            "snapshot.dump": ("medium", "data-export-or-backup filename"),
            "release.bak": ("medium", "data-export-or-backup filename"),
            "release.backup": ("medium", "data-export-or-backup filename"),
            "app.db": ("medium", "data-export-or-backup filename"),
            "app.sqlite": ("medium", "data-export-or-backup filename"),
            "app.sqlite3": ("medium", "data-export-or-backup filename"),
            "access.log": ("low", "log filename"),
            "nested/PROD.SQL": ("medium", "data-export-or-backup filename"),
            "nested/ACCESS.LOG": ("low", "log filename"),
            "prod.sql.gz": ("medium", "data-export-or-backup filename"),
            "app.db.zstd": ("medium", "data-export-or-backup filename"),
            "app.sqlite-wal": ("medium", "possible-database-sidecar filename"),
            "nested/STORE.DB-WAL": ("medium", "possible-database-sidecar filename"),
            "cache.sqlite3-shm": ("medium", "possible-database-sidecar filename"),
            "cache.sqlite-journal": ("medium", "possible-database-sidecar filename"),
        }
        for path, expected in candidates.items():
            with self.subTest(path=path):
                self.assertEqual(_classify(path.encode()), expected)
        for path in (".sql.gz", ".db.gz", "sample.sql.gz", "example.db.zstd"):
            with self.subTest(compressed_fixture=path):
                self.assertIsNone(_classify(path.encode()))

    def test_staged_index_and_cli_remain_deterministic_and_redacted(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            names = (".sql", ".db", ".log", ".db-wal",
                     "prod.sql", "snapshot.db", "access.log", "session.db-wal")
            for name in names:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *names)
            (root / "prod.sql").unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), 4)
            self.assertEqual({f["severity"] for f in findings}, {"medium", "low"})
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

    def test_ci_policy_and_committed_vs_staged_separation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            names = (".backup", "release.backup", "access.log",
                     ".sqlite3-shm", "cache.sqlite3-shm")
            for name in names:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *names)
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "medium"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_POLICY)
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "critical"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_OK)
            self.git(root, "-c", "user.name=Fixture", "-c",
                     "user.email=fixture@example.invalid", "commit",
                     "-qm", "synthetic data and log fixtures")
            self.assertEqual(run_git_path_checks(
                create_context(root, staged=True), staged_only=True), [])
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(len(tracked), 3)
            self.assertEqual({f["severity"] for f in tracked}, {"medium", "low"})


if __name__ == "__main__":
    unittest.main()
