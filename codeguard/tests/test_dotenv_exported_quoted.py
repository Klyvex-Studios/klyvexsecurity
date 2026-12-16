"""Synthetic coverage for exported quoted dotenv candidates; rule remains default-off."""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from codeguard.core import ScanContext
from codeguard.scanners.blob_reader import BlobRead
from codeguard.scanners.index_blobs import IndexBlob
from codeguard.scanners.secret_assignments import run_secret_assignment_checks

MARKER = b"SYNTHETIC_CANDIDATE_123456789"


class ExportedQuotedCandidateTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))

    def evaluate(self, path: bytes, content: bytes):
        entry = IndexBlob(path, "a" * 40)
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs", return_value=(entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob", return_value=BlobRead("read", content)):
                return run_secret_assignment_checks(self.context)

    def test_lf_crlf_redaction_and_determinism(self):
        content = (b"export API_KEY='" + MARKER + b"'\n"
                   b"  export AUTH_TOKEN=\"" + MARKER + b"\"\r\n")
        findings = self.evaluate(b"private/.env.local", content)
        self.assertEqual(len(findings), 2)
        self.assertEqual([f["metadata"]["line"] for f in findings], [1, 2])
        self.assertEqual([f["metadata"]["pattern"] for f in findings],
                         ["dotenv-exported-quoted"] * 2)
        self.assertTrue(all(f["confidence"] == "possible" for f in findings))
        self.assertEqual(findings, self.evaluate(b"private/.env.local", content))
        self.assertNotIn(MARKER.decode(), json.dumps(findings))
        self.assertNotIn("private/.env.local", json.dumps(findings))

    def test_narrow_scope_and_placeholders(self):
        candidate = b"export PASSWORD='" + MARKER + b"'\n"
        for path in (b"settings.py", b".env.example", b".env.sample",
                     b".env.template", b".env.dist", b"image.png"):
            with self.subTest(path=path):
                self.assertEqual(self.evaluate(path, candidate), [])
        self.assertEqual(len(self.evaluate(b".env.production", candidate)), 1)
        safe = (b"# export PASSWORD='" + MARKER + b"'\n"
                b"export PASSWORD='your_placeholder_long_value'\n"
                b"export API_KEY='short'\n"
                b"export OTHER_KEY='" + MARKER + b"'\n")
        self.assertEqual(self.evaluate(b".env", safe), [])

    def test_nonexported_quoted_assignments_accept_crlf(self):
        """Legacy quoted matcher must not silently miss Windows CRLF index blobs."""
        content = (b"API_KEY='" + MARKER + b"'\r\n"
                   b'PASSWORD="' + MARKER + b'"\n')
        for path in (b".env.production", b"settings.py"):
            with self.subTest(path=path):
                findings = self.evaluate(path, content)
                self.assertEqual(len(findings), 2)
                self.assertEqual([f["metadata"]["line"] for f in findings], [1, 2])
                self.assertEqual([f["metadata"]["pattern"] for f in findings],
                                 ["quoted-assignment", "quoted-assignment"])
                self.assertEqual(findings, self.evaluate(path, content))
                serialized = json.dumps(findings)
                self.assertNotIn(MARKER.decode(), serialized)
                self.assertNotIn(path.decode(), serialized)
                self.assertTrue(all(f["confidence"] == "possible" for f in findings))

    def test_nonexported_quoted_crlf_negative_cases(self):
        content = (b"# PASSWORD='" + MARKER + b"'\r\n"
                   b"OTHER_KEY='" + MARKER + b"'\r\n"
                   b"API_KEY='short'\r\n"
                   b"AUTH_TOKEN='your_placeholder_long_value'\r\n")
        self.assertEqual(self.evaluate(b".env", content), [])

    def test_template_families_skip_generic_quoted_matcher(self):
        quoted = b"API_KEY='" + MARKER + b"'\r\n"
        unquoted = b"PASSWORD=" + MARKER + b"\n"
        exported = b"export AUTH_TOKEN='" + MARKER + b"'\n"
        for suffix in (b"example", b"sample", b"template", b"dist"):
            for name in (b".env." + suffix, b".env." + suffix + b".local"):
                with self.subTest(name=name):
                    self.assertEqual(self.evaluate(name, quoted + unquoted + exported), [])
        self.assertEqual(len(self.evaluate(b".env.examplex", quoted)), 1)
        self.assertEqual(len(self.evaluate(b".env.production", quoted)), 1)
        self.assertEqual(len(self.evaluate(b"settings.py", quoted)), 1)

    def test_existing_quoted_and_unquoted_order(self):
        content = (b"api_key='" + MARKER + b"'\n"
                   b"export AUTH_TOKEN=\"" + MARKER + b"\"\n"
                   b"PASSWORD=" + MARKER + b"\n")
        findings = self.evaluate(b".env", content)
        self.assertEqual([f["metadata"]["line"] for f in findings], [1, 2, 3])
        self.assertEqual([f["metadata"]["pattern"] for f in findings],
                         ["quoted-assignment", "dotenv-exported-quoted", "dotenv-unquoted"])


if __name__ == "__main__":
    unittest.main()
