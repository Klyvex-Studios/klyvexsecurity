"""Synthetic SQLite sidecar filename checks for experimental Git metadata rules."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


class SQLiteSidecarFilenameTests(unittest.TestCase):
    def test_complete_database_sidecar_suffixes_are_possible_findings(self):
        for database_suffix in (".db", ".sqlite", ".sqlite3"):
            for sidecar in ("-wal", "-shm", "-journal"):
                name = ("synthetic" + database_suffix + sidecar).encode("ascii")
                with self.subTest(name=name):
                    self.assertEqual(
                        _classify(b"fixture/" + name),
                        ("medium", "possible-database-sidecar filename"),
                    )
        self.assertEqual(
            _classify(b"fixtures/SYNTHETIC.SQLITE3-WAL"),
            ("medium", "possible-database-sidecar filename"),
        )

    def test_samples_and_partial_suffixes_are_not_misclassified(self):
        safe = (
            b"notes.db-wal.txt",
            b"notes.sqlite-shm.example",
            b"notes.sqlite3-journal.sample",
            b"notes.db-walx",
            b"notes.sqlite3-journals",
            b"wal.txt",
            b"archive-wal",
        )
        for name in safe:
            with self.subTest(name=name):
                self.assertIsNone(_classify(b"fixtures/" + name))

    @unittest.skipUnless(shutil.which("git"), "Git is required")
    def test_staged_index_is_authoritative_and_evidence_is_redacted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            names = ("accounts.db-wal", "accounts.db-shm", "accounts.db-journal")
            marker = "SYNTHETIC_DATABASE_CONTENT_NOT_REAL"
            for name in names:
                (root / name).write_text(marker, encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(root), "add", "--", *names],
                check=True, capture_output=True,
            )
            # Remove an unstaged worktree copy; the index still owns its path.
            (root / names[0]).unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), len(names))
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))
            for finding in findings:
                self.assertEqual(finding["rule_id"], "KLY-GIT-001")
                self.assertEqual(finding["severity"], "medium")
                self.assertEqual(finding["confidence"], "possible")
                self.assertEqual(
                    finding["metadata"]["pattern"], "possible-database-sidecar filename"
                )
                self.assertEqual(len(finding["metadata"]["path_sha256"]), 64)
            serialized = json.dumps(findings)
            self.assertNotIn(marker, serialized)
            for name in names:
                self.assertNotIn(name, serialized)
            subprocess.run(
                ["git", "-C", str(root), "-c", "user.name=Fixture",
                 "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "synthetic sidecar baseline"],
                check=True, capture_output=True,
            )
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True), staged_only=True),
                [],
            )
            self.assertEqual(len(run_git_path_checks(create_context(root))), len(names))


if __name__ == "__main__":
    unittest.main()
