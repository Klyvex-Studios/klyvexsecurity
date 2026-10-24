"""Synthetic regression coverage for Python quoted assignments with # comments."""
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

MARKER = b"SYNTHETIC_INLINE_COMMENT_NOT_A_REAL_KEY_123456"


class PythonInlineCommentCandidateTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))

    def evaluate(self, content: bytes, path: bytes = b"src/config.py"):
        entry = IndexBlob(path, "a" * 40)
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs",
                   return_value=(entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob",
                       return_value=BlobRead("read", content)):
                return run_secret_assignment_checks(self.context)

    def test_quoted_inline_comments_are_detected_and_redacted(self):
        content = (
            b"# API_KEY = '" + MARKER + b"' # commented out\r\n"
            b"API_KEY = '" + MARKER + b"' # synthetic fixture\r\n"
            b"password = \"" + MARKER + b"\"# trailing comment\n"
        )
        findings = self.evaluate(content)
        self.assertEqual([f["metadata"]["line"] for f in findings], [2, 3])
        self.assertEqual([f["metadata"]["pattern"] for f in findings],
                         ["py-quoted-inline-comment"] * 2)
        self.assertEqual(findings, self.evaluate(content))
        self.assertTrue(all(f["confidence"] == "possible" and
                            f["evidence"][0]["redacted"] is True for f in findings))
        rendered = json.dumps(findings)
        self.assertNotIn(MARKER.decode(), rendered)
        self.assertNotIn("src/config.py", rendered)
        self.assertNotIn("synthetic fixture", rendered)

    def test_safe_negatives_and_language_boundaries(self):
        source = (
            b"# api_key = '" + MARKER + b"' # example\n"
            b"password = 'your_placeholder_value_123456' # placeholder\n"
            b"api_key = os.getenv('API_KEY') # runtime value\n"
            b"api_key = '" + MARKER + b"' + suffix # expression\n"
            b"api_key = 'short' # too short\n"
        )
        self.assertEqual(self.evaluate(source), [])
        positive = b"api_key = '" + MARKER + b"' # Python only\n"
        self.assertEqual(self.evaluate(positive, b"config.js"), [])
        self.assertEqual(self.evaluate(positive, b"config.tsx"), [])
        self.assertEqual(self.evaluate(positive, b"config.php"), [])
        dotenv = self.evaluate(positive, b".env")
        self.assertEqual(len(dotenv), 1)
        self.assertEqual(dotenv[0]["metadata"]["pattern"], "dotenv-quoted-comment")

    def test_multiline_string_examples_are_not_executable_assignments(self):
        source = (
            b'"""Documentation\n'
            b"api_key = '" + MARKER + b"' # sample\n"
            b'"""\n'
            b"password = '" + MARKER + b"' # actual assignment\n"
        )
        findings = self.evaluate(source)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["line"], 4)
        self.assertEqual(findings[0]["metadata"]["pattern"], "py-quoted-inline-comment")

    def test_plain_untyped_and_typed_python_assignments_keep_existing_rules(self):
        source = (
            b"api_key = '" + MARKER + b"'\n"
            b"password: str = '" + MARKER + b"' # typed\n"
        )
        findings = self.evaluate(source)
        self.assertEqual([f["metadata"]["pattern"] for f in findings],
                         ["quoted-assignment", "py-typed-variable-declaration"])
        self.assertNotIn(MARKER.decode(), json.dumps(findings))


@unittest.skipUnless(shutil.which("git"), "Git is required")
class PythonInlineCommentIndexTests(unittest.TestCase):
    def test_staged_index_content_not_worktree_and_post_commit_is_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            path = root / "config.py"
            path.write_bytes(b"api_key = '" + MARKER + b"' # staged\n")
            subprocess.run(["git", "-C", str(root), "add", "--", "config.py"], check=True)
            path.write_bytes(b"api_key = 'your_placeholder_value' # worktree\n")
            findings = run_secret_assignment_checks(
                create_context(root, staged=True), staged_only=True
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["metadata"]["pattern"], "py-quoted-inline-comment")
            self.assertNotIn(MARKER.decode(), json.dumps(findings))
            self.assertNotIn("config.py", json.dumps(findings))
            subprocess.run([
                "git", "-C", str(root), "-c", "user.name=Fixture",
                "-c", "user.email=fixture@example.invalid",
                "commit", "-qm", "synthetic baseline",
            ], check=True)
            self.assertEqual(run_secret_assignment_checks(
                create_context(root, staged=True), staged_only=True
            ), [])


if __name__ == "__main__":
    unittest.main()
