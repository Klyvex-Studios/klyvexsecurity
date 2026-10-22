"""Synthetic, metadata-only structured personal-data export classification tests."""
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


class StructuredDataFilenameMatrix(unittest.TestCase):
    def test_bounded_positive_and_negative_examples(self):
        # Filename heuristics are NOT a measured production false-positive rate.
        candidates = (
            "customer-records.jsonl", "employee_roster.ndjson",
            "payroll-export.tsv", "production-users.json",
            "client_dump.json", "prod_user_backup.json",
        )
        safe = (
            "users.json", "client.json", "customers.ndjson",
            "production-config.json", "customer-template.json",
            "production-users.sample.json", "mock-employee-records.jsonl",
            "endusers-export.json", "employee_roster.txt",
            "public-api.json", "customer-export.json.example",
        )
        for name in candidates:
            with self.subTest(candidate=name):
                self.assertEqual(
                    _classify(("synthetic/" + name).encode()),
                    ("medium", "potential-structured-personal-data-export filename"),
                )
        for name in safe:
            with self.subTest(safe=name):
                self.assertIsNone(_classify(("synthetic/" + name).encode()))


@unittest.skipUnless(shutil.which("git"), "Git is required")
class StructuredDataGitIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def invoke(self, command):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(self.root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_staged_and_tracked_privacy_determinism(self):
        candidates = ("customer-records.jsonl", "production-users.json", "payroll-export.tsv")
        safe = ("users.json", "production-users.sample.json")
        marker = "SYNTHETIC_NOT_PERSONAL_DATA_0123456789"
        for name in candidates + safe:
            (self.root / name).write_text(marker, encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", "--", *candidates, *safe],
                       check=True, capture_output=True)
        for command in ("scan", "staged"):
            with self.subTest(command=command):
                status, output, errors = self.invoke(command)
                self.assertEqual(status, EXIT_OK)
                findings = [f for f in json.loads(output)["findings"]
                            if f["rule_id"] == "KLY-GIT-001"]
                self.assertEqual(len(findings), len(candidates))
                self.assertTrue(all(f["severity"] == "medium" and
                                    f["confidence"] == "possible" for f in findings))
                self.assertTrue(all(len(f["metadata"]["path_sha256"]) == 64 for f in findings))
                self.assertEqual(output, self.invoke(command)[1])
                for name in candidates + safe:
                    self.assertNotIn(name, output + errors)
                self.assertNotIn(marker, output + errors)


if __name__ == "__main__":
    unittest.main()
