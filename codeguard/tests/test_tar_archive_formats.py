"""Synthetic tar archive format coverage for CodeGuard (partial Issue #5)."""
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


class TarArchiveFormatTests(unittest.TestCase):
    def test_backup_cues_in_supported_tar_formats(self):
        for name in (
            "db-backup.tar", "db-export.tar.xz", "payroll-dump.tar.bz2",
            "customer-backups.tar.zst", "db-backup.tar.gz",
            "db-export.tgz", "db-backup.zip",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    _classify(("synthetic/" + name).encode()),
                    ("medium", "potential-backup-archive filename"),
                )

    def test_neutral_and_fixture_tar_names_are_not_flagged(self):
        for name in (
            "source.tar", "client-utils.tar.xz", "exporter.tar.bz2",
            "backupplan.tar.zst", "db-backup-fixture.tar",
            "test-db-export.tar.xz", "customer-dump.sample.tar.zst",
            "db-backup.tar.xz.sample",
        ):
            with self.subTest(name=name):
                self.assertIsNone(_classify(("synthetic/" + name).encode()))

    def test_non_archive_classification_is_unchanged(self):
        self.assertEqual(
            _classify(b"synthetic/customer-export.csv"),
            ("medium", "potential-personal-data-export filename"),
        )
        self.assertEqual(
            _classify(b"synthetic/db.sql.gz"),
            ("medium", "data-export-or-backup filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git is required")
class TarArchiveGitPrivacyTests(unittest.TestCase):
    def test_staged_and_tracked_are_redacted_and_deterministic(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            positive = ("db-backup.tar", "db-export.tar.xz", "payroll-dump.tar.bz2",
                        "customer-backups.tar.zst")
            negative = ("client-utils.tar.xz", "test-db-export.tar.zst")
            marker = "SYNTHETIC_TAR_FORMAT_MARKER_NOT_FOR_OUTPUT"
            for name in positive + negative:
                (root / name).write_text(marker, encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(root), "add", "--", *positive, *negative],
                check=True, capture_output=True,
            )
            (root / "db-export.tar.xz").unlink()
            for mode in ("scan", "staged"):
                with self.subTest(mode=mode):
                    def invoke():
                        out, err = io.StringIO(), io.StringIO()
                        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                            status = main([mode, "--project", str(root), "--format", "json"])
                        return status, out.getvalue(), err.getvalue()
                    status, output, errors = invoke()
                    self.assertEqual(status, EXIT_OK, errors)
                    findings = [
                        finding for finding in json.loads(output)["findings"]
                        if finding["rule_id"] == "KLY-GIT-001"
                    ]
                    self.assertEqual(len(findings), len(positive))
                    for finding in findings:
                        self.assertEqual(finding["confidence"], "possible")
                        self.assertEqual(
                            finding["metadata"]["pattern"],
                            "potential-backup-archive filename",
                        )
                        self.assertEqual(len(finding["metadata"]["path_sha256"]), 64)
                    self.assertEqual(output, invoke()[1])
                    for name in positive + negative:
                        self.assertNotIn(name, output + errors)
                    self.assertNotIn(marker, output + errors)


if __name__ == "__main__":
    unittest.main()
