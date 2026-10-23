"""Synthetic service-account JSON filename boundary tests (partial Issue #5)."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


class ServiceAccountJsonFilenameTests(unittest.TestCase):
    def test_narrow_cloud_key_filename_candidates(self):
        candidates = (
            "service-account.json", "service_account_key.json",
            "gcp-service-account.json", "google.service.account.credentials.json",
            "prod-service-account-key.json", "FIREBASE-SERVICE-ACCOUNT.JSON",
        )
        for name in candidates:
            with self.subTest(candidate=name):
                self.assertEqual(
                    _classify(("synthetic/" + name).encode("utf-8")),
                    ("high", "possible-service-account-key filename"),
                )

    def test_safe_documents_and_ambiguous_names_are_not_flagged(self):
        safe = (
            "serviceaccount.json", "account-service.json",
            "service-account-config.json", "service-account-schema.json",
            "service-account.example.json", "service-account-test.json",
            "service-account.json.example", "service-account-key.json.sample",
            "service-account.jsonl", "service-account.txt",
            "public-service-account.json", "service-account-dummy.json",
            "service-account-export.json", "user-service-account.json",
        )
        for name in safe:
            with self.subTest(safe=name):
                self.assertIsNone(_classify(("synthetic/" + name).encode("utf-8")))


@unittest.skipUnless(shutil.which("git"), "Git is required")
class ServiceAccountJsonGitTests(unittest.TestCase):
    def test_index_only_tracked_and_staged_findings_remain_redacted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            candidates = ("service-account.json", "gcp-service-account.json")
            safe = ("service-account-schema.json", "service-account.example.json")
            marker = "SYNTHETIC_NOT_A_CREDENTIAL_987654321"
            for name in candidates + safe:
                (root / name).write_text(marker, encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(root), "add", *candidates, *safe], check=True
            )
            staged = create_context(root, staged=True)
            findings = run_git_path_checks(staged, staged_only=True)
            self.assertEqual(len(findings), len(candidates))
            self.assertEqual(findings, run_git_path_checks(staged, staged_only=True))
            self.assertTrue(all(f["rule_id"] == "KLY-GIT-001" for f in findings))
            self.assertTrue(all(f["severity"] == "high" for f in findings))
            self.assertTrue(all(f["confidence"] == "possible" for f in findings))
            output = json.dumps(findings, sort_keys=True)
            self.assertNotIn(marker, output)
            for name in candidates + safe:
                self.assertNotIn(name, output)
            # Git metadata, not current worktree bytes, determines this rule.
            (root / candidates[0]).unlink()
            self.assertEqual(findings, run_git_path_checks(staged, staged_only=True))
            self.assertEqual(findings, run_git_path_checks(create_context(root)))


    def test_committed_candidate_is_not_a_staged_change(self):
        # A committed credential-like filename must not appear in staged-only
        # output until it is actually staged again. Full scanning still sees it.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            candidate = root / "service-account-key.json"
            candidate.write_text("SYNTHETIC_ONLY\\n", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(root), "add", "service-account-key.json"],
                check=True,
            )
            subprocess.run(
                ["git", "-C", str(root), "-c", "user.name=Fixture",
                 "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "baseline"],
                check=True,
            )
            staged = create_context(root, staged=True)
            self.assertEqual(staged.staged_paths, ())
            self.assertEqual(run_git_path_checks(staged, staged_only=True), [])
            tracked = run_git_path_checks(create_context(root))
            self.assertEqual(len(tracked), 1)
            self.assertEqual(
                tracked[0]["metadata"]["pattern"],
                "possible-service-account-key filename",
            )
            self.assertNotIn("service-account-key.json", json.dumps(tracked))
            # An unstaged worktree edit must not change the staged-only result.
            candidate.write_text("SYNTHETIC_UNSTAGED_EDIT\\n", encoding="utf-8")
            self.assertEqual(
                run_git_path_checks(create_context(root, staged=True), staged_only=True),
                [],
            )


if __name__ == "__main__":
    unittest.main()
