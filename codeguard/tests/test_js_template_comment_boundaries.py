"""Synthetic regression: static JS template text is not a block-comment opener."""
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

MARKER = b"SYNTHETIC_TEMPLATE_BOUNDARY_VALUE_123456"


class TemplateCommentBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))

    def evaluate(self, path: bytes, content: bytes):
        entry = IndexBlob(path, "a" * 40)
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs",
                   return_value=(entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob",
                       return_value=BlobRead("read", content)):
                return run_secret_assignment_checks(self.context)

    def test_unclosed_comment_cue_inside_static_template_does_not_hide_real_assignment(self):
        source = (
            b"const documentation = `\n"
            b"/*\n"
            b"credential examples, not executable code\n"
            b"`;\n"
            b"const apiKey = '" + MARKER + b"';\n"
        )
        for suffix in (b".js", b".ts", b".jsx", b".tsx"):
            with self.subTest(suffix=suffix):
                path = b"src/config" + suffix
                findings = self.evaluate(path, source)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0]["metadata"]["line"], 5)
                self.assertEqual(findings[0]["metadata"]["pattern"], "js-variable-declaration")
                self.assertEqual(findings, self.evaluate(path, source))
                rendered = json.dumps(findings)
                self.assertNotIn(MARKER.decode(), rendered)
                self.assertNotIn(path.decode(), rendered)
                self.assertNotIn("credential examples", rendered)

    def test_static_template_body_assignment_is_still_suppressed(self):
        source = (
            b"const documentation = `\n"
            b"/*\n"
            b"api_key = '" + MARKER + b"'\n"
            b"`;\n"
            b"const password = '" + MARKER + b"';\n"
        )
        findings = self.evaluate(b"config.tsx", source)
        self.assertEqual([f["metadata"]["line"] for f in findings], [5])

    def test_real_standalone_block_comment_remains_suppressed(self):
        source = (
            b"/*\n"
            b"const apiKey = '" + MARKER + b"';\n"
            b"*/\n"
            b"const documentation = `\n"
            b"/*\n"
            b"`;\n"
            b"const password = '" + MARKER + b"';\n"
        )
        findings = self.evaluate(b"config.js", source)
        self.assertEqual([f["metadata"]["line"] for f in findings], [7])
        self.assertNotIn(MARKER.decode(), json.dumps(findings))

    def test_unterminated_real_comment_remains_suppressed(self):
        source = (
            b"/*\n"
            b"const documentation = `\n"
            b"example\n"
            b"`;\n"
            b"const apiKey = '" + MARKER + b"';\n"
        )
        self.assertEqual(self.evaluate(b"config.jsx", source), [])


@unittest.skipUnless(shutil.which("git"), "Git is required")
class TemplateCommentBoundaryIndexTests(unittest.TestCase):
    def test_staged_index_is_authoritative_even_if_worktree_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            source = root / "config.tsx"
            source.write_bytes(
                b"const documentation = `\n/*\n`;\n"
                b"const apiKey = '" + MARKER + b"';\n"
            )
            subprocess.run(["git", "-C", str(root), "add", "--", "config.tsx"], check=True)
            source.write_bytes(b"const apiKey = 'your_placeholder_value';\n")
            staged = run_secret_assignment_checks(
                create_context(root, staged=True), staged_only=True
            )
            self.assertEqual(len(staged), 1)
            self.assertEqual(staged[0]["metadata"]["line"], 4)
            self.assertNotIn(MARKER.decode(), json.dumps(staged))
            self.assertNotIn("config.tsx", json.dumps(staged))
            subprocess.run([
                "git", "-C", str(root), "-c", "user.name=Fixture",
                "-c", "user.email=fixture@example.invalid",
                "commit", "-qm", "synthetic baseline",
            ], check=True)
            self.assertEqual(
                run_secret_assignment_checks(
                    create_context(root, staged=True), staged_only=True
                ), []
            )


if __name__ == "__main__":
    unittest.main()
