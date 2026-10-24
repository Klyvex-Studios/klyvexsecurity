"""Synthetic, default-off JS/TS static-template false-positive regressions."""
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

MARKER = b"SYNTHETIC_STATIC_TEMPLATE_EXAMPLE_123456"


class JsStaticTemplateTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))

    def evaluate(self, path: bytes, content: bytes):
        entry = IndexBlob(path, "a" * 40)
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs",
                   return_value=(entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob",
                       return_value=BlobRead("read", content)):
                return run_secret_assignment_checks(self.context)

    def test_static_multiline_examples_suppressed_but_real_assignment_detected(self):
        content = (
            b"const guide = `\n"
            b"api_key = '" + MARKER + b"'\n"
            b"const authToken = '" + MARKER + b"';\n"
            b"`;\n"
            b"const password = '" + MARKER + b"';\n"
        )
        for path in (b"src/guide.js", b"src/guide.ts"):
            with self.subTest(path=path):
                findings = self.evaluate(path, content)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0]["metadata"]["line"], 5)
                self.assertEqual(findings[0]["metadata"]["pattern"],
                                 "js-variable-declaration")
                self.assertEqual(findings, self.evaluate(path, content))
                self.assertNotIn(MARKER.decode(), json.dumps(findings))
                self.assertNotIn(path.decode(), json.dumps(findings))

    def test_escaped_backtick_keeps_template_body_masked(self):
        content = (
            b"export const docs = `\n"
            b"password = '" + MARKER + b"'\n"
            b"escaped \\` character\n"
            b"`;\n"
            b"let apiKey = '" + MARKER + b"';\n"
        )
        findings = self.evaluate(b"src/docs.ts", content)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["line"], 5)

    def test_escaped_dollar_interpolation_uses_backslash_parity(self):
        # Odd backslash counts escape a dollar; even counts do not.
        for count in (1, 2, 3, 4):
            with self.subTest(backslashes=count):
                content = (
                    b"const guide = " + bytes([96]) + b"\n"
                    + b"api_key = '" + MARKER + b"'\n"
                    + (b"\\" * count) + b"$" + b"{syntheticValue}\n"
                    + bytes([96]) + b";\n"
                    + b"const password = '" + MARKER + b"';\n"
                )
                findings = self.evaluate(b"src/guide.ts", content)
                expected = [5] if count % 2 else [2, 5]
                self.assertEqual(
                    [item["metadata"]["line"] for item in findings], expected
                )
                self.assertNotIn(MARKER.decode(), json.dumps(findings))
                self.assertNotIn("src/guide.ts", json.dumps(findings))

    def test_interpolated_and_unterminated_templates_are_not_masked(self):
        # Without a complete static literal, do not claim that the entire
        # span is inert: interpolation can contain executable JS expressions.
        interpolated = (
            b"const docs = `\n"
            b"api_key = '" + MARKER + b"'\n"
            b"${runtimeValue}\n"
            b"`;\n"
        )
        unterminated = b"const docs = `\napi_key = '" + MARKER + b"'\n"
        for content in (interpolated, unterminated):
            with self.subTest(content=content[:25]):
                findings = self.evaluate(b"src/docs.js", content)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0]["metadata"]["line"], 2)

    def test_non_js_ts_heuristics_are_unchanged(self):
        content = b"const docs = `\napi_key = '" + MARKER + b"'\n`;\n"
        self.assertEqual(self.evaluate(b"docs.js", content), [])
        self.assertEqual(self.evaluate(b"docs.ts", content), [])
        self.assertEqual(len(self.evaluate(b"docs.json", content)), 1)


@unittest.skipUnless(shutil.which("git"), "Git is required")
class JsStaticTemplateGitFixtureTests(unittest.TestCase):
    def test_staged_index_not_unstaged_worktree_and_redaction(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            source = root / "docs.js"
            source.write_bytes(
                b"const guide = `\n"
                b"api_key = '" + MARKER + b"'\n"
                b"`;\n"
                b"const password = '" + MARKER + b"';\n"
            )
            subprocess.run(["git", "-C", str(root), "add", "--", "docs.js"],
                           check=True)
            source.write_bytes(b"const password = 'your_placeholder_here';\n")
            findings = run_secret_assignment_checks(
                create_context(root, staged=True), staged_only=True
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["metadata"]["line"], 4)
            self.assertNotIn(MARKER.decode(), json.dumps(findings))
            self.assertNotIn("docs.js", json.dumps(findings))


if __name__ == "__main__":
    unittest.main()
