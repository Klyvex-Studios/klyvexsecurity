"""Synthetic tests for Python multiline-string candidate suppression (Issue #5)."""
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


MARKER = b"SYNTHETIC_NOT_REAL_CREDENTIAL_123456"


class PythonMultilineStringCandidateTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))

    def evaluate(self, content: bytes, path: bytes = b"src/settings.py"):
        entry = IndexBlob(path, "a" * 40)
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs", return_value=(entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob", return_value=BlobRead("read", content)):
                return run_secret_assignment_checks(self.context)

    def test_multiline_docstrings_suppress_typed_and_untyped_candidates(self):
        content = (
            b'"""Synthetic example only\n'
            b"password: str = '" + MARKER + b"'\n"
            b"api_key = '" + MARKER + b"'\n"
            b'"""\n'
            b"api_key: str = '" + MARKER + b"'\n"
            b"r'''More example text\n"
            b"password: str = '" + MARKER + b"'\n"
            b"'''\n"
            b"password = '" + MARKER + b"'\n"
        )
        findings = self.evaluate(content)
        self.assertEqual([f["metadata"]["line"] for f in findings], [5, 9])
        self.assertEqual(
            [f["metadata"]["pattern"] for f in findings],
            ["py-typed-variable-declaration", "quoted-assignment"],
        )
        self.assertEqual(findings, self.evaluate(content))
        self.assertNotIn(MARKER.decode(), json.dumps(findings))
        self.assertNotIn("src/settings.py", json.dumps(findings))

    def test_unclosed_multiline_source_keeps_existing_candidate_behavior(self):
        # A tokenizer error must not silently produce a false-clean scan.
        content = b'"""\n' + b"password: str = '" + MARKER + b"'\n"
        findings = self.evaluate(content)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["line"], 2)
        self.assertNotIn(MARKER.decode(), json.dumps(findings))

    def test_non_python_candidate_behavior_is_unchanged(self):
        content = b"password = '" + MARKER + b"'\n"
        self.assertEqual(len(self.evaluate(content, b"src/settings.js")), 1)


@unittest.skipUnless(shutil.which("git"), "Git is required")
class PythonMultilineStringStagedFixtureTests(unittest.TestCase):
    def test_staged_index_ignores_docstring_and_preserves_actual_assignment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            path = root / "settings.py"
            path.write_bytes(
                b'"""\n'
                + b"password: str = '" + MARKER + b"'\n"
                + b'"""\n'
                + b"api_key: str = '" + MARKER + b"'\n"
            )
            subprocess.run(["git", "-C", str(root), "add", "settings.py"], check=True)
            path.write_bytes(b"api_key: str = 'your_placeholder_123456'\n")
            findings = run_secret_assignment_checks(
                create_context(root, staged=True), staged_only=True
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["metadata"]["line"], 4)
            self.assertEqual(findings[0]["metadata"]["pattern"], "py-typed-variable-declaration")
            self.assertNotIn(MARKER.decode(), json.dumps(findings))
            self.assertNotIn("settings.py", json.dumps(findings))


if __name__ == "__main__":
    unittest.main()
