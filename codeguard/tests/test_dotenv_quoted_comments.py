"""Synthetic regression coverage for quoted dotenv assignments with inline comments.

The experimental detector is opt-in and reads bounded Git-index blobs only.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from codeguard.core import ScanContext, ScannerRegistry
from codeguard.scanners.blob_reader import BlobRead
from codeguard.scanners.index_blobs import IndexBlob
from codeguard.scanners.secret_assignments import run_secret_assignment_checks, scanner

MARKER = b"SYNTHETIC_NON_CREDENTIAL_123456789"


class QuotedDotenvCommentTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))

    def evaluate(self, path: bytes, content: bytes):
        entry = IndexBlob(path, "a" * 40)
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs", return_value=(entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob", return_value=BlobRead("read", content)):
                return run_secret_assignment_checks(self.context)

    def test_quoted_inline_comments_lf_crlf_export_and_redaction(self):
        content = (
            b"API_KEY='" + MARKER + b"' # synthetic note\n"
            b"export PASSWORD=\"" + MARKER + b"\" # synthetic note\r\n"
            b"AUTH_TOKEN='" + MARKER + b"' #\r\n"
        )
        findings = self.evaluate(b"private/.env.production", content)
        self.assertEqual([f["metadata"]["line"] for f in findings], [1, 2, 3])
        self.assertEqual(
            [f["metadata"]["pattern"] for f in findings],
            ["dotenv-quoted-comment"] * 3,
        )
        self.assertTrue(all(f["confidence"] == "possible" for f in findings))
        self.assertEqual(findings, self.evaluate(b"private/.env.production", content))
        serialized = json.dumps(findings, sort_keys=True)
        self.assertNotIn(MARKER.decode(), serialized)
        self.assertNotIn("private/.env.production", serialized)
        registry = ScannerRegistry()
        registry.register(scanner())
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs", return_value=(IndexBlob(b"private/.env.production", "a" * 40),)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob", return_value=BlobRead("read", content)):
                self.assertEqual(len(registry.collect(self.context)), 3)

    def test_false_positive_and_scope_boundaries(self):
        candidate = b"API_KEY='" + MARKER + b"' # synthetic note\r\n"
        # Python now has its own opt-in inline-# assignment heuristic;
        # this is not dotenv rule leakage into a non-dotenv file.
        python_findings = self.evaluate(b"settings.py", candidate)
        self.assertEqual(len(python_findings), 1)
        self.assertEqual(python_findings[0]["metadata"]["pattern"], "py-quoted-inline-comment")
        self.assertNotIn(MARKER.decode(), json.dumps(python_findings))
        for path in (
            b"config.json", b".env.example",
            b".env.production.sample", b".env.local.template",
            b".env.dist", b"image.png",
        ):
            with self.subTest(path=path):
                self.assertEqual(self.evaluate(path, candidate), [])
        self.assertEqual(len(self.evaluate(b".env", candidate)), 1)
        self.assertEqual(len(self.evaluate(b".env.production", candidate)), 1)
        negatives = (
            b"# API_KEY='" + MARKER + b"' # ignored\n"
            b"OTHER_KEY='" + MARKER + b"' # ignored\n"
            b"PASSWORD='your_placeholder_value' # ignored\n"
            b"API_KEY='short' # ignored\n"
        )
        self.assertEqual(self.evaluate(b".env", negatives), [])

    def test_existing_plain_quoted_and_unquoted_patterns_unchanged(self):
        content = (
            b"API_KEY='" + MARKER + b"'\n"
            b"export PASSWORD=\"" + MARKER + b"\"\r\n"
            b"AUTH_TOKEN=" + MARKER + b" # note\n"
        )
        findings = self.evaluate(b".env", content)
        self.assertEqual([f["metadata"]["pattern"] for f in findings], [
            "quoted-assignment", "dotenv-exported-quoted", "dotenv-unquoted",
        ])


if __name__ == "__main__":
    unittest.main()
