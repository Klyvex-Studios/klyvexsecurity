"""Synthetic CSV export filename boundary regression tests (Issue #5 partial)."""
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


class CsvExportFilenameMatrix(unittest.TestCase):
    def test_subject_and_export_cue_are_whole_tokens(self):
        positives = (
            "customer-export.csv", "employee_roster.csv",
            "prod_user_backup.csv", "production-users.csv",
            "client.dump.csv", "payroll_records.csv",
        )
        negatives = (
            "users.csv", "client.csv", "customer-guide.csv",
            "employee_roster.txt", "endusers-export.csv",
            "customerexport.csv", "production-config.csv",
            "customer-template.csv", "customer-export.sample.csv",
            "mock-employee-roster.csv", "test_customer_export.csv",
            "customer-export.csv.example", "README.csv",
        )
        for name in positives:
            with self.subTest(candidate=name):
                self.assertEqual(
                    _classify(("synthetic/" + name).encode()),
                    ("medium", "potential-personal-data-export filename"),
                )
        for name in negatives:
            with self.subTest(safe=name):
                self.assertIsNone(_classify(("synthetic/" + name).encode()))

    def test_existing_structured_and_backup_classifications_remain(self):
        self.assertEqual(
            _classify(b"synthetic/customer-records.jsonl"),
            ("medium", "potential-structured-personal-data-export filename"),
        )
        self.assertEqual(
            _classify(b"synthetic/db-backup.zip"),
            ("medium", "potential-backup-archive filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git is required")
class CsvExportGitIntegration(unittest.TestCase):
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

    def test_staged_and_tracked_privacy_determinism(self):
        candidates = ("customer-export.csv", "employee_roster.csv",
                      "production-users.csv")
        safe = ("users.csv", "endusers-export.csv",
                "customer-export.sample.csv")
        marker = "SYNTHETIC_CSV_ONLY_NO_PERSONAL_DATA_0123456789"
        for name in candidates + safe:
            (self.root / name).write_text(marker, encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", "--",
                        *candidates, *safe], check=True, capture_output=True)
        # Staged path metadata must survive a later worktree-only removal.
        (self.root / "employee_roster.csv").unlink()
        for command in ("scan", "staged"):
            with self.subTest(command=command):
                code, output, errors = self.invoke(command)
                self.assertEqual(code, EXIT_OK, errors)
                findings = [f for f in json.loads(output)["findings"]
                            if f["rule_id"] == "KLY-GIT-001"]
                self.assertEqual(len(findings), len(candidates))
                self.assertTrue(all(
                    f["severity"] == "medium"
                    and f["confidence"] == "possible"
                    and f["metadata"]["pattern"] ==
                    "potential-personal-data-export filename"
                    and len(f["metadata"]["path_sha256"]) == 64
                    for f in findings
                ))
                self.assertEqual(output, self.invoke(command)[1])
                for name in candidates + safe:
                    self.assertNotIn(name, output + errors)
                self.assertNotIn(marker, output + errors)


if __name__ == "__main__":
    unittest.main()
