"""Synthetic tests for experimental, default-off index assignment checks."""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codeguard.core import CodeGuardError, ScanContext, ScannerRegistry, create_context
from codeguard.scanners.blob_reader import BlobRead
from codeguard.scanners.index_blobs import IndexBlob
from codeguard.scanners.secret_assignments import run_secret_assignment_checks, scanner


class SecretAssignmentUnitTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))
        self.entry = IndexBlob(b"private/config.py", "a" * 40)

    def evaluate(self, content: bytes):
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs", return_value=(self.entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob", return_value=BlobRead("read", content)):
                return run_secret_assignment_checks(self.context)

    def test_redaction_determinism_and_contract(self):
        marker = b"SYNTHETIC_NOT_A_REAL_CREDENTIAL_12345"
        content = b"api_key = '" + marker + b"'\npassword: \"" + marker + b"\"\n"
        findings = self.evaluate(content)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings, self.evaluate(content))
        self.assertTrue(all(f["rule_id"] == "KLY-GIT-003" and f["confidence"] == "possible" for f in findings))
        self.assertNotIn(marker.decode(), json.dumps(findings))
        self.assertNotIn("private/config.py", json.dumps(findings))
        registry = ScannerRegistry()
        registry.register(scanner())
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs", return_value=(self.entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob", return_value=BlobRead("read", content)):
                self.assertEqual(len(registry.collect(self.context)), 2)

    def test_false_positive_matrix(self):
        safe = (b"# api_key = 'SYNTHETIC_MARKER_123456'\n"
                b"password = 'your_password_placeholder'\n"
                b"auth_token = 'example_something_long'\n"
                b"api_key = os.getenv('API_KEY')\n"
                b"password = 'short'\n")
        self.assertEqual(self.evaluate(safe), [])
        self.assertEqual(self.evaluate(b"\x00api_key='SYNTHETIC_MARKER_123456'"), [])
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs", return_value=(IndexBlob(b"image.png", "a" * 40),)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob") as read:
                self.assertEqual(run_secret_assignment_checks(self.context), [])
                read.assert_not_called()

    def test_crlf_and_embedded_nul_do_not_skip_other_assignments(self):
        marker = b"SYNTHETIC_NOT_A_REAL_CREDENTIAL_12345"
        content = (b"api_key = '" + marker + b"'\\r\\n"
                   b"binary-prefix\\x00noise\\n"
                   b"password = '" + marker + b"'\\r\\n")
        findings = self.evaluate(content)
        self.assertEqual(len(findings), 2)
        self.assertEqual([item["metadata"]["line"] for item in findings], [1, 3])
        self.assertNotIn(marker.decode("ascii"), json.dumps(findings))

    def test_fail_closed_limits(self):
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs", return_value=(self.entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob", return_value=BlobRead("oversize", None)):
                with self.assertRaisesRegex(CodeGuardError, "blob size"):
                    run_secret_assignment_checks(self.context)
        with patch("codeguard.scanners.secret_assignments.MAX_CANDIDATE_BLOBS", 0):
            with patch("codeguard.scanners.secret_assignments.regular_index_blobs", return_value=(self.entry,)):
                with self.assertRaisesRegex(CodeGuardError, "candidate count"):
                    run_secret_assignment_checks(self.context)
        with patch("codeguard.scanners.secret_assignments.MAX_TOTAL_BYTES", 1):
            with self.assertRaisesRegex(CodeGuardError, "total size"):
                self.evaluate(b"two bytes")
        with patch("codeguard.scanners.secret_assignments.MAX_FINDINGS", 0):
            with self.assertRaisesRegex(CodeGuardError, "findings"):
                self.evaluate(b"api_key = 'SYNTHETIC_MARKER_123456'\n")

    def test_non_git_is_empty(self):
        self.assertEqual(run_secret_assignment_checks(ScanContext(root=Path("."), git_root=None)), [])


@unittest.skipUnless(shutil.which("git"), "Git is required")
class SecretAssignmentGitFixtureTests(unittest.TestCase):
    def test_staged_bytes_not_modified_worktree_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            file = root / "config.py"
            file.write_bytes(b"api_key = 'SYNTHETIC_STAGED_MARKER_123456'\n")
            subprocess.run(["git", "-C", str(root), "add", "config.py"], check=True)
            file.write_bytes(b"api_key = 'your_placeholder_here'\n")
            findings = run_secret_assignment_checks(create_context(root, staged=True), staged_only=True)
            self.assertEqual(len(findings), 1)
            self.assertNotIn("SYNTHETIC_STAGED_MARKER", json.dumps(findings))
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture",
                            "-c", "user.email=fixture@example.invalid", "commit", "-qm", "baseline"], check=True)
            self.assertEqual(run_secret_assignment_checks(create_context(root, staged=True), staged_only=True), [])


if __name__ == "__main__":
    unittest.main()
