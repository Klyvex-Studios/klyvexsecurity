"""Synthetic regression coverage for experimental Python typed credential candidates."""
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


class PythonTypedCandidateTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))
        self.marker = b"SYNTHETIC_NOT_A_REAL_CREDENTIAL_123456"

    def evaluate(self, content: bytes, path: bytes = b"src/settings.py"):
        entry = IndexBlob(path, "a" * 40)
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs", return_value=(entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob", return_value=BlobRead("read", content)):
                return run_secret_assignment_checks(self.context)

    def test_python_str_annotations_redacted_and_deterministic(self):
        content = (
            b"# password: str = '" + self.marker + b"'\r\n"
            b"API_KEY: str = '" + self.marker + b"'\r\n"
            b"password: str = \"" + self.marker + b"\" # fixture only\r\n"
        )
        findings = self.evaluate(content)
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings, self.evaluate(content))
        self.assertEqual([f["metadata"]["line"] for f in findings], [2, 3])
        self.assertTrue(all(
            f["metadata"]["pattern"] == "py-typed-variable-declaration"
            and f["confidence"] == "possible"
            and f["evidence"][0]["redacted"] is True
            for f in findings
        ))
        output = json.dumps(findings)
        self.assertNotIn(self.marker.decode(), output)
        self.assertNotIn("src/settings.py", output)

    def test_safe_negatives_and_language_boundary(self):
        content = (
            b"# password: str = 'SYNTHETIC_NOT_REAL_123456'\n"
            b"password: Str = 'SYNTHETIC_NOT_REAL_123456'\n"
            b"password: bytes = 'SYNTHETIC_NOT_REAL_123456'\n"
            b"password: str = f'SYNTHETIC_NOT_REAL_123456'\n"
            b"password: str = os.getenv('PASSWORD')\n"
            b"password: str = 'short'\n"
            b"password: str = 'your_placeholder_123456'\n"
            b"password: str = 'example_long_value_123456'\n"
            b"password: str = 'SYNTHETIC_NOT_REAL_123456' + suffix\n"
        )
        self.assertEqual(self.evaluate(content), [])
        positive = b"password: str = 'SYNTHETIC_NOT_REAL_123456'\n"
        self.assertEqual(self.evaluate(positive, b"src/settings.js"), [])
        self.assertEqual(self.evaluate(positive, b"src/settings.ts"), [])

    def test_existing_untyped_python_assignments_unchanged(self):
        content = b"api_key = 'SYNTHETIC_NOT_REAL_123456'\n"
        findings = self.evaluate(content)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["pattern"], "quoted-assignment")


@unittest.skipUnless(shutil.which("git"), "Git is required")
class PythonTypedCandidateGitFixtureTests(unittest.TestCase):
    def test_staged_typed_literal_not_worktree_placeholder(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            path = root / "settings.py"
            marker = b"SYNTHETIC_STAGED_NOT_A_REAL_KEY_123456"
            path.write_bytes(b"api_key: str = '" + marker + b"'\n")
            subprocess.run(["git", "-C", str(root), "add", "settings.py"], check=True)
            path.write_bytes(b"api_key: str = 'your_placeholder_123456'\n")
            findings = run_secret_assignment_checks(create_context(root, staged=True), staged_only=True)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["metadata"]["pattern"], "py-typed-variable-declaration")
            self.assertNotIn(marker.decode(), json.dumps(findings))
            self.assertNotIn("settings.py", json.dumps(findings))


if __name__ == "__main__":
    unittest.main()
