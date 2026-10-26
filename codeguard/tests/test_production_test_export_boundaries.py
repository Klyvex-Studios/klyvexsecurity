"""Synthetic regression tests for production-labelled test data exports (Issue #5)."""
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


class ProductionTestExportBoundaryTests(unittest.TestCase):
    def test_explicit_production_overrides_test_token_only(self):
        cases = {
            "prod_users_test_export.csv": "potential-personal-data-export filename",
            "test-prod-users-export.jsonl": "potential-structured-personal-data-export filename",
            "production-employee-test-records.tsv": "potential-structured-personal-data-export filename",
            "live_customer_tests.ndjson": "potential-structured-personal-data-export filename",
            "nested/PROD_USERS_TEST_EXPORT.CSV": "potential-personal-data-export filename",
        }
        for name, pattern in cases.items():
            with self.subTest(name=name):
                self.assertEqual(_classify(name.encode()), ("medium", pattern))

    def test_strong_fixtures_and_nonproduction_test_stay_excluded(self):
        for name in (
            "test-users-export.csv", "test_users_export.json",
            "prod_users_sample_export.csv", "live_customer_fixture_records.tsv",
            "prod_users_template_export.jsonl", "production-client-mock-export.csv",
            "product_users_test_export.csv", "prod_config_test.json",
            "users.json", "users-test.csv", "customer-test-records.ndjson",
        ):
            with self.subTest(name=name):
                self.assertIsNone(_classify(name.encode()))
        self.assertEqual(
            _classify(b"customer-export.csv"),
            ("medium", "potential-personal-data-export filename"),
        )
        self.assertEqual(
            _classify(b"backup-prod-users.zip"),
            ("medium", "potential-backup-archive filename"),
        )


@unittest.skipUnless(shutil.which("git"), "Git is required")
class ProductionTestExportGitTests(unittest.TestCase):
    def git(self, root: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    def invoke(self, root: Path, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_staged_index_and_redacted_deterministic_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            candidates = ("prod_users_test_export.csv", "test-prod-users-export.jsonl",
                          "production-employee-test-records.tsv")
            safe = ("test-users-export.csv", "prod_users_sample_export.csv")
            for name in candidates + safe:
                (root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            self.git(root, "add", "--", *candidates, *safe)
            (root / candidates[0]).unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), 3)
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))
            self.assertTrue(all(f["severity"] == "medium" and
                                f["confidence"] == "possible" for f in findings))
            for command in ("scan", "staged"):
                status, output, errors = self.invoke(root, command)
                self.assertEqual(status, EXIT_OK)
                selected = [f for f in json.loads(output)["findings"]
                            if f["rule_id"] == "KLY-GIT-001"]
                self.assertEqual(len(selected), 3)
                self.assertEqual(output, self.invoke(root, command)[1])
                for name in candidates + safe:
                    self.assertNotIn(name, output + errors)
                self.assertNotIn("SYNTHETIC_ONLY", output + errors)

    def test_ci_threshold_and_staged_vs_committed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            self.git(root, "init", "-q")
            (root / "prod_users_test_export.csv").write_text(
                "SYNTHETIC_ONLY", encoding="utf-8"
            )
            self.git(root, "add", "--", "prod_users_test_export.csv")
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "medium"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_POLICY)
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "high"\n', encoding="utf-8"
            )
            self.assertEqual(self.invoke(root, "ci")[0], EXIT_OK)
            self.git(root, "-c", "user.name=Fixture", "-c",
                     "user.email=fixture@example.invalid", "commit", "-qm",
                     "synthetic production-test export fixture")
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True), staged_only=True), []
            )
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(len(tracked), 1)
            self.assertEqual(
                tracked[0]["metadata"]["pattern"],
                "potential-personal-data-export filename",
            )


if __name__ == "__main__":
    unittest.main()
