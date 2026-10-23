"""Synthetic archive filename exclusion tests; partial Issue #5."""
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

POSITIVE = (
    "db-backup.tar", "db-export.tar.xz", "payroll-dump.tar.bz2",
    "customer-backups.tar.zst", "db-backup.tar.gz", "db-export.tgz",
    "db-backup.zip", "db-dump.7z",
)
NEGATIVE = (
    "db-backup-fake.tar", "fake-db-export.tar.xz",
    "payroll-dump-synthetic.tar.bz2", "testing-customer-backups.tar.zst",
    "db-backup-fixtures.tar.gz", "examples-db-export.tgz",
    "samples-db-backup.zip", "db-dump-testing.7z",
)


class ArchiveFixtureCueTests(unittest.TestCase):
    def test_labeled_synthetic_matrix(self):
        self.assertEqual(len(POSITIVE), len(NEGATIVE))
        self.assertEqual(len(POSITIVE), 8)
        for name in POSITIVE:
            with self.subTest(positive=name):
                self.assertEqual(
                    _classify(("synthetic/" + name).encode()),
                    ("medium", "potential-backup-archive filename"),
                )
        for name in NEGATIVE:
            with self.subTest(negative=name):
                self.assertIsNone(_classify(("synthetic/" + name).encode()))

    def test_token_boundary_and_unrelated_rules(self):
        for name in ("db-backup-fakeish.tar", "syntheticdb-backup.tar.xz"):
            self.assertEqual(
                _classify(("synthetic/" + name).encode()),
                ("medium", "potential-backup-archive filename"),
            )
        self.assertEqual(
            _classify(b"synthetic/customer-export-fake.csv"),
            ("medium", "potential-personal-data-export filename"),
        )
        self.assertEqual(
            _classify(b"synthetic/db.sql.gz"),
            ("medium", "data-export-or-backup filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git is required")
class ArchiveFixtureGitTests(unittest.TestCase):
    def test_staged_and_tracked_are_private_and_deterministic(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            marker = "SYNTHETIC_ARCHIVE_MARKER"
            names = POSITIVE + NEGATIVE
            for name in names:
                (root / name).write_text(marker, encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(root), "add", "--", *names],
                check=True, capture_output=True,
            )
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
                        f for f in json.loads(output)["findings"]
                        if f["rule_id"] == "KLY-GIT-001"
                    ]
                    self.assertEqual(len(findings), len(POSITIVE))
                    for finding in findings:
                        self.assertEqual(finding["confidence"], "possible")
                        self.assertEqual(
                            finding["metadata"]["pattern"],
                            "potential-backup-archive filename",
                        )
                        self.assertEqual(len(finding["metadata"]["path_sha256"]), 64)
                    self.assertEqual(output, invoke()[1])
                    for name in names:
                        self.assertNotIn(name, output + errors)
                    self.assertNotIn(marker, output + errors)


if __name__ == "__main__":
    unittest.main()
