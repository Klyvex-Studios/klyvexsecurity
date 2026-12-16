"""Synthetic JS/TS trailing-line-comment credential candidate regressions."""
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

MARKER = b"SYNTHETIC_TRAILING_COMMENT_VALUE_12345"


class JsTrailingCommentTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))

    def evaluate(self, path: bytes, content: bytes):
        entry = IndexBlob(path, "a" * 40)
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs",
                   return_value=(entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob",
                       return_value=BlobRead("read", content)):
                return run_secret_assignment_checks(self.context)

    def test_js_and_ts_trailing_comments_detected_and_redacted(self):
        for path in (b"src/keys.js", b"src/keys.ts"):
            with self.subTest(path=path):
                content = (
                    b"const apiKey = '" + MARKER + b"'; // synthetic note\n"
                    b"export let authToken = \"" + MARKER + b"\" // another note\n"
                    b"var password = '" + MARKER + b"';\r\n"
                )
                findings = self.evaluate(path, content)
                self.assertEqual(len(findings), 3)
                self.assertEqual(
                    [f["metadata"]["line"] for f in findings], [1, 2, 3]
                )
                self.assertTrue(all(
                    f["metadata"]["pattern"] == "js-variable-declaration"
                    and f["confidence"] == "possible" for f in findings
                ))
                self.assertEqual(findings, self.evaluate(path, content))
                serialized = json.dumps(findings)
                self.assertNotIn(MARKER.decode(), serialized)
                self.assertNotIn(path.decode(), serialized)
                self.assertNotIn("synthetic note", serialized)

    def test_typescript_annotated_literals_with_line_comments(self):
        content = (
            b"export const apiKey: string = '" + MARKER + b"'; // synthetic\n"
            b"let password: string = \"" + MARKER + b"\"// synthetic\r\n"
        )
        findings = self.evaluate(b"src/config.ts", content)
        self.assertEqual([f["metadata"]["line"] for f in findings], [1, 2])
        self.assertTrue(all(
            f["metadata"]["pattern"] == "ts-typed-variable-declaration"
            for f in findings
        ))
        self.assertEqual(self.evaluate(b"src/config.js", content), [])
        self.assertNotIn(MARKER.decode(), json.dumps(findings))

    def test_comment_boundary_and_non_literal_false_positives(self):
        content = (
            b"// const apiKey = '" + MARKER + b"'; // comment\n"
            b"const apiKey = process.env.API_KEY; // expression\n"
            b"const apiKey = 'your_placeholder_here'; // placeholder\n"
            b"const apiKey = '" + MARKER + b"'; /* block comment */\n"
            b"const apiKey = '" + MARKER + b"'; // allowed trailing comment\n"
        )
        findings = self.evaluate(b"src/config.js", content)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["line"], 5)

    def test_non_js_ts_languages_not_broadened(self):
        content = b"const apiKey = '" + MARKER + b"'; // synthetic\n"
        for path in (b"settings.py", b"settings.php", b"settings.json"):
            with self.subTest(path=path):
                self.assertEqual(self.evaluate(path, content), [])


@unittest.skipUnless(shutil.which("git"), "Git is required")
class JsTrailingCommentIndexTests(unittest.TestCase):
    def test_staged_index_content_and_post_commit_exclusion(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            source = root / "config.ts"
            source.write_bytes(
                b"const apiKey: string = '" + MARKER + b"'; // staged\n"
            )
            subprocess.run(["git", "-C", str(root), "add", "--", "config.ts"],
                           check=True)
            source.write_bytes(b"const apiKey: string = 'your_placeholder_here';\n")
            staged = run_secret_assignment_checks(
                create_context(root, staged=True), staged_only=True
            )
            self.assertEqual(len(staged), 1)
            self.assertEqual(staged[0]["metadata"]["line"], 1)
            self.assertNotIn(MARKER.decode(), json.dumps(staged))
            self.assertNotIn("config.ts", json.dumps(staged))
            subprocess.run([
                "git", "-C", str(root), "-c", "user.name=Fixture",
                "-c", "user.email=fixture@example.invalid", "commit",
                "-qm", "synthetic baseline"
            ], check=True)
            self.assertEqual(run_secret_assignment_checks(
                create_context(root, staged=True), staged_only=True
            ), [])


if __name__ == "__main__":
    unittest.main()
