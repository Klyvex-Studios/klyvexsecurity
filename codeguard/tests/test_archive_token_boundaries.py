"""Synthetic archive-name boundary checks for CodeGuard (partial Issue #5)."""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.cli import EXIT_OK, main
from codeguard.scanners.git_paths import _classify


class ArchiveTokenBoundaryTests(unittest.TestCase):
    def test_archive_cues_require_whole_tokens(self):
        candidates = (
            "db-backup.zip", "db_export.tgz", "backup.tar.gz",
            "customer-dump.7z", "exports-2026.zip", "payroll-backups.tar.gz",
        )
        safe = (
            "db-utils.zip", "backupplan.zip", "database-client.zip",
            "exporter.zip", "dumpster.7z", "dbbackup.zip",
            "db-restore-tool.zip", "customer-export.sample.zip",
            "db-backup-fixture.zip", "test-customer-dump.7z",
            "backup.zip.sample", "README.zip",
        )
        for name in candidates:
            with self.subTest(candidate=name):
                self.assertEqual(
                    _classify(("synthetic/" + name).encode("utf-8")),
                    ("medium", "potential-backup-archive filename"),
                )
        for name in safe:
            with self.subTest(safe=name):
                self.assertIsNone(_classify(("synthetic/" + name).encode("utf-8")))

    def test_existing_non_archive_indicators_unchanged(self):
        self.assertEqual(
            _classify(b"synthetic/db.sql.gz"),
            ("medium", "data-export-or-backup filename"),
        )
        self.assertEqual(
            _classify(b"synthetic/customer-export.csv"),
            ("medium", "potential-personal-data-export filename"),
        )
        self.assertEqual(
            _classify(b"synthetic/.env.production"),
            ("high", "configuration-or-key filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git is required")
class ArchiveGitPrivacyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def invoke(self, command):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main([command, "--project", str(self.root), "--format", "json"])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_staged_and_tracked_advisory_is_private_and_deterministic(self):
        candidates = ("db-backup.zip", "db_export.tgz", "customer-dump.7z")
        safe = ("backupplan.zip", "database-client.zip", "db-backup-fixture.zip")
        marker = "SYNTHETIC_ARCHIVE_CONTENT_NEVER_EMIT_13579"
        for name in candidates + safe:
            (self.root / name).write_text(marker, encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(self.root), "add", "--", *candidates, *safe],
            check=True, capture_output=True,
        )
        (self.root / "db_export.tgz").unlink()
        for command in ("scan", "staged"):
            with self.subTest(command=command):
                code, output, errors = self.invoke(command)
                self.assertEqual(code, EXIT_OK, errors)
                findings = [
                    item for item in json.loads(output)["findings"]
                    if item["rule_id"] == "KLY-GIT-001"
                ]
                self.assertEqual(len(findings), len(candidates))
                for finding in findings:
                    self.assertEqual(finding["severity"], "medium")
                    self.assertEqual(finding["confidence"], "possible")
                    self.assertEqual(
                        finding["metadata"]["pattern"],
                        "potential-backup-archive filename",
                    )
                    self.assertEqual(len(finding["metadata"]["path_sha256"]), 64)
                self.assertEqual(output, self.invoke(command)[1])
                for name in candidates + safe:
                    self.assertNotIn(name, output + errors)
                self.assertNotIn(marker, output + errors)


if __name__ == "__main__":
    unittest.main()
