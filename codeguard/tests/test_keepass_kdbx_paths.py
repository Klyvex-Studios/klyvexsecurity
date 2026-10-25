"""Synthetic KeePass vault filename checks; Issue #5 partial acceptance."""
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


class KeepassVaultFilenameTests(unittest.TestCase):
    def test_exact_extension_and_sample_boundaries(self):
        positives = ("vault.kdbx", "nested/Personal.KDBX", "backup/archive.kdbx")
        negatives = (".kdbx", "vault.kdbxx", "vault.kdbx.txt",
                     "vault.kdbx.example", "vault.kdbx.sample",
                     "vault.kdbx.template", "vault.kdbx.dist", "README.md")
        for name in positives:
            with self.subTest(candidate=name):
                self.assertEqual(
                    _classify(name.encode("utf-8")),
                    ("medium", "possible-keepass-vault filename"),
                )
        for name in negatives:
            with self.subTest(near_miss=name):
                self.assertIsNone(_classify(name.encode("utf-8")))

    def test_staged_index_without_worktree_and_redacted_hash(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "nested").mkdir()
            path = root / "nested" / "vault.KDBX"
            marker = "SYNTHETIC_VAULT_BYTES_NEVER_EMIT"
            path.write_text(marker, encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--", "nested/vault.KDBX"],
                           check=True)
            path.unlink()
            context = create_context(root, staged=True)
            staged = run_git_path_checks(context, staged_only=True)
            self.assertEqual(staged, run_git_path_checks(context))
            self.assertEqual(len(staged), 1)
            finding = staged[0]
            self.assertEqual((finding["severity"], finding["confidence"]),
                             ("medium", "possible"))
            self.assertEqual(finding["metadata"]["path_sha256"],
                             hashlib.sha256(b"nested/vault.KDBX").hexdigest())
            rendered = json.dumps(staged, sort_keys=True)
            self.assertNotIn("nested/vault.KDBX", rendered)
            self.assertNotIn(marker, rendered)
            self.assertEqual(staged, run_git_path_checks(context, staged_only=True))

    def test_cli_determinism_redaction_and_configured_ci_policy(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "vault.kdbx").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            (root / "vault.kdbx.example").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "--",
                            "vault.kdbx", "vault.kdbx.example"], check=True)

            def invoke(command):
                stdout, stderr = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    exit_code = main([command, "--project", str(root), "--format", "json"])
                return exit_code, stdout.getvalue(), stderr.getvalue()

            for command in ("scan", "staged", "ci"):
                with self.subTest(command=command):
                    exit_code, output, errors = invoke(command)
                    self.assertEqual(exit_code, EXIT_OK)
                    findings = [f for f in json.loads(output)["findings"]
                                if f["rule_id"] == "KLY-GIT-001"]
                    self.assertEqual(len(findings), 1)
                    self.assertEqual(findings[0]["severity"], "medium")
                    self.assertNotIn("vault.kdbx", output + errors)
                    self.assertNotIn("SYNTHETIC_ONLY", output + errors)
                    self.assertEqual(output, invoke(command)[1])

            (root / ".klyvex.toml").write_text(
                '[codeguard]\nfail_on = "medium"\n', encoding="utf-8"
            )
            exit_code, output, errors = invoke("ci")
            self.assertEqual(exit_code, EXIT_POLICY)
            self.assertNotIn("vault.kdbx", output + errors)
            self.assertEqual(output, invoke("ci")[1])

    def test_committed_vault_is_tracked_but_not_staged(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "passwords.kdbx").write_text("SYNTHETIC_ONLY", encoding="utf-8")
            subprocess.run(["git", "-C", str(root), "add", "passwords.kdbx"], check=True)
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture",
                            "-c", "user.email=fixture@example.invalid",
                            "commit", "-qm", "synthetic vault fixture"], check=True)
            context = create_context(root, staged=True)
            self.assertEqual(run_git_path_checks(context, staged_only=True), [])
            findings = run_git_path_checks(context)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["metadata"]["pattern"],
                             "possible-keepass-vault filename")


if __name__ == "__main__":
    unittest.main()
