"""Synthetic PEM filename boundary and Git-index regression tests (Issue #5)."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from codeguard.core import create_context
from codeguard.scanners.git_paths import _classify, run_git_path_checks


class PrivatePemFilenameBoundaryTests(unittest.TestCase):
    def test_conservative_private_key_pem_candidates(self):
        candidates = (
            "id_rsa.pem", "id_dsa.pem", "id_ecdsa.pem", "id_ed25519.pem",
            "private-key.pem", "my_private_key.pem", "server.private.key.pem",
            "PRIVATE_KEY.PEM",
        )
        for name in candidates:
            with self.subTest(candidate=name):
                result = _classify(("fixtures/" + name).encode("utf-8"))
                self.assertEqual(result, ("high", "private-key-or-keystore filename"))

    def test_public_certificate_and_ambiguous_pem_names_are_excluded(self):
        safe = (
            "certificate.pem", "ca.pem", "chain.pem", "public-key.pem",
            "public_key.pem", "private-cert.pem", "notprivate-key.pem",
            "privatekey.pem", "my-private-key.pem.example",
            "private-key.pem.sample", "server.pem", "rsa-public.pem",
        )
        for name in safe:
            with self.subTest(safe=name):
                self.assertIsNone(_classify(("fixtures/" + name).encode("utf-8")))


@unittest.skipUnless(shutil.which("git"), "Git is required")
class PrivatePemFilenameGitTests(unittest.TestCase):
    def test_tracked_and_staged_index_paths_are_redacted_and_deterministic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            candidates = ("private-key.pem", "id_ed25519.pem")
            safe = ("certificate.pem", "public-key.pem")
            marker = "SYNTHETIC_NOT_A_PRIVATE_KEY_123456"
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
            self.assertTrue(all(f["confidence"] == "possible" for f in findings))
            self.assertTrue(all(f["severity"] == "high" for f in findings))
            output = json.dumps(findings, sort_keys=True)
            self.assertNotIn(marker, output)
            for name in candidates + safe:
                self.assertNotIn(name, output)
            # A changed worktree must not affect staged/index-only metadata.
            (root / "private-key.pem").unlink()
            self.assertEqual(findings, run_git_path_checks(staged, staged_only=True))
            self.assertEqual(findings, run_git_path_checks(create_context(root)))


if __name__ == "__main__":
    unittest.main()
