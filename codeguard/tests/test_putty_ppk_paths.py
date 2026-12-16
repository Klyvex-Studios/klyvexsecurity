"""Synthetic PuTTY private-key filename regression checks (Issue #5 partial)."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.cli import EXIT_OK, EXIT_POLICY, main
from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


class PuttyPrivateKeyPathTests(unittest.TestCase):
    def test_classifier_filename_boundaries(self):
        positives = ("deploy.ppk", "nested/TeamKey.PPK", "keys/backup-key.ppk")
        negatives = (".ppk", "deploy.ppkx", "deploy.ppk.txt",
                     "deploy.ppk.example", "deploy.ppk.sample",
                     "deploy.ppk.template", "deploy.ppk.dist", "README.md")
        for path in positives:
            with self.subTest(positive=path):
                self.assertEqual(
                    _classify(path.encode("utf-8")),
                    ("high", "possible-putty-private-key filename"),
                )
        for path in negatives:
            with self.subTest(negative=path):
                self.assertIsNone(_classify(path.encode("utf-8")))

    def test_index_only_staged_key_is_detected_without_contents(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "keys").mkdir()
            path = root / "keys" / "deploy.ppk"
            marker = "SYNTHETIC_KEY_CONTENT_NEVER_EMIT"
            path.write_text(marker, encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--", "keys/deploy.ppk"],
                           check=True)
            path.unlink()
            context = create_context(root, staged=True)
            staged = run_git_path_checks(context, staged_only=True)
            tracked = run_git_path_checks(context)
            self.assertEqual(len(staged), 1)
            self.assertEqual(staged, tracked)
            finding = staged[0]
            self.assertEqual(finding["severity"], "high")
            self.assertEqual(finding["confidence"], "possible")
            self.assertEqual(finding["metadata"]["path_sha256"],
                             hashlib.sha256(b"keys/deploy.ppk").hexdigest())
            output = json.dumps(staged, sort_keys=True)
            self.assertNotIn("keys/deploy.ppk", output)
            self.assertNotIn(marker, output)
            self.assertEqual(staged, run_git_path_checks(context, staged_only=True))

    def test_cli_redaction_and_policy_threshold(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "deployment.ppk").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            (root / "deployment.ppk.example").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--",
                            "deployment.ppk", "deployment.ppk.example"], check=True)

            def invoke(command):
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = main([command, "--project", str(root), "--format", "json"])
                return code, stdout.getvalue(), stderr.getvalue()

            for command, expected_code in (("scan", EXIT_OK), ("staged", EXIT_OK),
                                           ("ci", EXIT_POLICY)):
                with self.subTest(command=command):
                    code, output, errors = invoke(command)
                    self.assertEqual(code, expected_code)
                    data = json.loads(output)
                    keys = [f for f in data["findings"] if f["rule_id"] == "KLY-GIT-001"]
                    self.assertEqual(len(keys), 1)
                    self.assertEqual(keys[0]["severity"], "high")
                    self.assertNotIn("deployment.ppk", output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)
                    self.assertEqual(output, invoke(command)[1])

    def test_after_commit_staged_is_empty_but_tracked_remains(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "key.PPK").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "key.PPK"], check=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture",
                            "-c", "user.email=fixture@example.invalid",
                            "commit", "-qm", "synthetic fixture"], check=True)
            context = create_context(root, staged=True)
            self.assertEqual(run_git_path_checks(context, staged_only=True), [])
            findings = run_git_path_checks(context)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["severity"], "high")


if __name__ == "__main__":
    unittest.main()
