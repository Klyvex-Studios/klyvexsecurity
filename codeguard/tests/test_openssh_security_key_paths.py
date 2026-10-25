"""Synthetic OpenSSH security-key identity filename checks (Issue #5 partial)."""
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


@unittest.skipUnless(shutil.which("git"), "Git is required")
class OpenSshSecurityKeyFilenameTests(unittest.TestCase):
    def test_exact_names_case_nested_paths_and_near_misses(self):
        positives = ("id_ed25519_sk", "nested/ID_ECDSA_SK",
                     "keys/id_ed25519_sk.pem")
        negatives = ("id_ed25519_sk.pub", "id_ecdsa_sk.pub",
                     "id_ed25519_sk.example", "id_ed25519_sk.sample",
                     "id_ed25519_skx", "backup_id_ed25519_sk",
                     "id_ed25519_sk.txt", "README.md")
        for path in positives:
            with self.subTest(positive=path):
                self.assertEqual(_classify(path.encode()),
                                 ("high", "configuration-or-key filename")
                                 if not path.endswith(".pem") else
                                 ("high", "private-key-or-keystore filename"))
        for path in negatives:
            with self.subTest(negative=path):
                self.assertIsNone(_classify(path.encode()))

    def test_staged_index_only_after_worktree_removal_and_redaction(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "nested").mkdir()
            filename = "nested/id_ed25519_sk"
            marker = "SYNTHETIC_KEY_HANDLE_NOT_A_PRIVATE_KEY"
            (root / filename).write_text(marker, encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--", filename], check=True)
            (root / filename).unlink()
            context = create_context(root, staged=True)
            findings = run_git_path_checks(context, staged_only=True)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings, run_git_path_checks(context, staged_only=True))
            finding = findings[0]
            self.assertEqual((finding["severity"], finding["confidence"]),
                             ("high", "possible"))
            self.assertEqual(finding["metadata"]["path_sha256"],
                             hashlib.sha256(filename.encode()).hexdigest())
            output = json.dumps(findings, sort_keys=True)
            self.assertNotIn(filename, output)
            self.assertNotIn(marker, output)

    def test_cli_determinism_and_ci_policy_threshold(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "id_ecdsa_sk").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            (root / "id_ecdsa_sk.pub").write_text("SYNTHETIC_PUBLIC", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--",
                            "id_ecdsa_sk", "id_ecdsa_sk.pub"], check=True)

            def invoke(command):
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    status = main([command, "--project", str(root), "--format", "json"])
                return status, stdout.getvalue(), stderr.getvalue()

            for command, expected in (("scan", EXIT_OK), ("staged", EXIT_OK),
                                      ("ci", EXIT_POLICY)):
                with self.subTest(command=command):
                    status, output, errors = invoke(command)
                    self.assertEqual(status, expected)
                    findings = [f for f in json.loads(output)["findings"]
                                if f["rule_id"] == "KLY-GIT-001"]
                    self.assertEqual(len(findings), 1)
                    self.assertEqual(findings[0]["severity"], "high")
                    self.assertNotIn("id_ecdsa_sk", output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)
                    self.assertEqual(output, invoke(command)[1])
            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "critical"\n', encoding="utf-8"
            )
            self.assertEqual(invoke("ci")[0], EXIT_OK)

    def test_committed_identity_not_newly_staged(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "id_ed25519_sk").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "id_ed25519_sk"], check=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture",
                            "-c", "user.email=fixture@example.invalid",
                            "commit", "-qm", "synthetic security key fixture"], check=True)
            context = create_context(root, staged=True)
            self.assertEqual(run_git_path_checks(context, staged_only=True), [])
            findings = run_git_path_checks(context)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["confidence"], "possible")


if __name__ == "__main__":
    unittest.main()
