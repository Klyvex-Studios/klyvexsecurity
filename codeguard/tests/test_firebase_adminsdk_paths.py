"""Synthetic Firebase Admin SDK key filename checks (Issue #5 partial)."""
from __future__ import annotations

import contextlib
import hashlib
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

KEY_NAME = "demo-project-firebase-adminsdk-a1b2c-0123456789ab.json"


@unittest.skipUnless(shutil.which("git"), "Git is required")
class FirebaseAdminSdkFilenameTests(unittest.TestCase):
    def test_exact_download_shape_and_near_misses(self):
        positives = (KEY_NAME, "nested/DEMO-PROJECT-FIREBASE-ADMINSDK-A1B2C-0123456789AB.JSON")
        negatives = (
            "firebase-adminsdk-a1b2c-0123456789ab.json",
            "demo-project-firebase-adminsdk-abcd-0123456789ab.json",
            "demo-project-firebase-adminsdk-a1b2c-012345678.json",
            "demo-project-firebase-adminsdk-a1b2c-0123456789az.json",
            "demo-project-firebase-adminsdk-a1b2c-0123456789ab.jsonl",
            KEY_NAME + ".example",
            "example-project-" + KEY_NAME,
            "demo-project-firebase-config.json",
            "demo-project-service-account.json.example",
        )
        for path in positives:
            with self.subTest(positive=path):
                self.assertEqual(
                    _classify(path.encode()),
                    ("high", "possible-firebase-adminsdk-key filename"),
                )
        for path in negatives:
            with self.subTest(negative=path):
                self.assertIsNone(_classify(path.encode()))

    def test_staged_index_after_worktree_deletion_is_redacted(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "nested").mkdir()
            filename = "nested/" + KEY_NAME
            marker = "SYNTHETIC_NOT_A_REAL_PRIVATE_KEY"
            (root / filename).write_text(marker, encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--", filename], check=True)
            (root / filename).unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))
            self.assertEqual((findings[0]["severity"], findings[0]["confidence"]),
                             ("high", "possible"))
            self.assertEqual(findings[0]["metadata"]["path_sha256"],
                             hashlib.sha256(filename.encode()).hexdigest())
            serialized = json.dumps(findings, sort_keys=True)
            self.assertNotIn(filename, serialized)
            self.assertNotIn(marker, serialized)

    def test_cli_determinism_and_policy_threshold(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / KEY_NAME).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            (root / "demo-project-firebase-config.json").write_text("{}", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--", KEY_NAME,
                            "demo-project-firebase-config.json"], check=True)

            def invoke(command):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    status = main([command, "--project", str(root), "--format", "json"])
                return status, out.getvalue(), err.getvalue()

            for command, expected in (("scan", EXIT_OK), ("staged", EXIT_OK),
                                      ("ci", EXIT_POLICY)):
                with self.subTest(command=command):
                    status, output, errors = invoke(command)
                    self.assertEqual(status, expected)
                    findings = [f for f in json.loads(output)["findings"]
                                if f["rule_id"] == "KLY-GIT-001"]
                    self.assertEqual(len(findings), 1)
                    self.assertEqual(findings[0]["confidence"], "possible")
                    self.assertNotIn(KEY_NAME, output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)
                    self.assertEqual(output, invoke(command)[1])
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "critical"\n', encoding="utf-8"
            )
            self.assertEqual(invoke("ci")[0], EXIT_OK)

    def test_committed_key_filename_not_newly_staged(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / KEY_NAME).write_text("SYNTHETIC_ONLY", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--", KEY_NAME], check=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture",
                            "-c", "user.email=fixture@example.invalid",
                            "commit", "-qm", "synthetic filename fixture"], check=True)
            context = create_context(root, staged=True)
            self.assertEqual(run_git_path_checks(context, staged_only=True), [])
            findings = run_git_path_checks(context)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["confidence"], "possible")


if __name__ == "__main__":
    unittest.main()
