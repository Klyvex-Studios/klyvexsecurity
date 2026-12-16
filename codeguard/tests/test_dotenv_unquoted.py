"""Synthetic regression tests for default-off unquoted dotenv candidates."""
from __future__ import annotations
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from codeguard.core import ScanContext, create_context
from codeguard.scanners.blob_reader import BlobRead
from codeguard.scanners.index_blobs import IndexBlob
from codeguard.scanners.secret_assignments import run_secret_assignment_checks

MARKER = b"SYNTHETIC_CANDIDATE_123456789"

class DotenvCandidateTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))

    def evaluate(self, path: bytes, content: bytes):
        entry = IndexBlob(path, "a" * 40)
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs", return_value=(entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob", return_value=BlobRead("read", content)):
                return run_secret_assignment_checks(self.context)

    def test_unquoted_redacted_ordered_and_deterministic(self):
        content = b"API_KEY=" + MARKER + b"\r\nexport AUTH_TOKEN=" + MARKER + b" # synthetic\r\n"
        findings = self.evaluate(b"private/.env.local", content)
        self.assertEqual(len(findings), 2)
        self.assertEqual([f["metadata"]["line"] for f in findings], [1, 2])
        self.assertEqual([f["metadata"]["pattern"] for f in findings], ["dotenv-unquoted"] * 2)
        self.assertTrue(all(f["confidence"] == "possible" for f in findings))
        self.assertEqual(findings, self.evaluate(b"private/.env.local", content))
        self.assertNotIn(MARKER.decode(), json.dumps(findings))
        self.assertNotIn("private/.env.local", json.dumps(findings))

    def test_scope_templates_and_false_positives(self):
        content = b"PASSWORD=" + MARKER + b"\n"
        for path in (b"settings.py", b"config.env", b".env.example", b".env.sample",
                     b".env.template", b".env.dist", b"image.png"):
            with self.subTest(path=path):
                self.assertEqual(self.evaluate(path, content), [])
        for path in (b".env", b".env.local", b"nested/.env.production"):
            with self.subTest(path=path):
                self.assertEqual(len(self.evaluate(path, content)), 1)
        safe = (b"# PASSWORD=" + MARKER + b"\n"
                b"PASSWORD=your_placeholder_long_value\n"
                b"API_KEY=example_value_12345678\n"
                b"AUTH_TOKEN=ENV_REF_MARKER\n"
                b"SECRET_KEY=short\n")
        self.assertEqual(self.evaluate(b".env", safe.replace(b"ENV_REF_MARKER", b"$" + b"{ENV_VARIABLE}")), [])

    def test_quoted_compatibility_and_mixed_order(self):
        content = b"password='" + MARKER + b"'\napi_key=" + MARKER + b"\n"
        findings = self.evaluate(b".env", content)
        self.assertEqual([f["metadata"]["line"] for f in findings], [1, 2])
        self.assertEqual([f["metadata"]["pattern"] for f in findings],
                         ["quoted-assignment", "dotenv-unquoted"])

@unittest.skipUnless(shutil.which("git"), "Git is required")
class DotenvGitFixtureTests(unittest.TestCase):
    def test_staged_index_not_modified_worktree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            file = root / ".env"
            file.write_bytes(b"API_KEY=" + MARKER + b"\n")
            subprocess.run(["git", "-C", str(root), "add", ".env"], check=True)
            file.write_bytes(b"API_KEY=your_placeholder_long_value\n")
            findings = run_secret_assignment_checks(create_context(root, staged=True), staged_only=True)
            self.assertEqual(len(findings), 1)
            self.assertNotIn(MARKER.decode(), json.dumps(findings))
            subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture",
                            "-c", "user.email=fixture@example.invalid",
                            "commit", "-qm", "synthetic baseline"], check=True)
            self.assertEqual(run_secret_assignment_checks(create_context(root, staged=True), staged_only=True), [])

if __name__ == "__main__":
    unittest.main()
