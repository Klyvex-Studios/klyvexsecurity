"""Synthetic acceptance for default-off JavaScript/TypeScript variable candidates."""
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

MARKER = b"SYNTHETIC_JS_CANDIDATE_123456789"


class JsVariableCandidateTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))

    def evaluate(self, path: bytes, content: bytes):
        entry = IndexBlob(path, "a" * 40)
        with patch(
            "codeguard.scanners.secret_assignments.regular_index_blobs",
            return_value=(entry,),
        ):
            with patch(
                "codeguard.scanners.secret_assignments.read_index_blob",
                return_value=BlobRead("read", content),
            ):
                return run_secret_assignment_checks(self.context)

    def test_const_let_var_export_and_redacted_determinism(self):
        content = (
            b"const apiKey = '" + MARKER + b"';\n"
            b"export let AUTH_TOKEN = \"" + MARKER + b"\"\r\n"
            b"var password='" + MARKER + b"'\n"
        )
        findings = self.evaluate(b"private/settings.js", content)
        self.assertEqual(len(findings), 3)
        self.assertEqual([f["metadata"]["line"] for f in findings], [1, 2, 3])
        self.assertEqual(
            [f["metadata"]["pattern"] for f in findings],
            ["js-variable-declaration"] * 3,
        )
        self.assertTrue(all(f["confidence"] == "possible" for f in findings))
        self.assertEqual(findings, self.evaluate(b"private/settings.js", content))
        serialized = json.dumps(findings)
        self.assertNotIn(MARKER.decode(), serialized)
        self.assertNotIn("private/settings.js", serialized)

    def test_ts_typed_string_literals_are_redacted_and_ts_only(self):
        content = (
            b"const apiKey: string = '" + MARKER + b"';\n"
            b"export let authToken: string = \"" + MARKER + b"\"\r\n"
            b"var password : string='" + MARKER + b"'\n"
        )
        findings = self.evaluate(b"src/config.ts", content)
        self.assertEqual(len(findings), 3)
        self.assertEqual([f["metadata"]["line"] for f in findings], [1, 2, 3])
        self.assertEqual(
            [f["metadata"]["pattern"] for f in findings],
            ["ts-typed-variable-declaration"] * 3,
        )
        self.assertTrue(all(f["confidence"] == "possible" for f in findings))
        self.assertEqual(findings, self.evaluate(b"src/config.ts", content))
        self.assertNotIn(MARKER.decode(), json.dumps(findings))
        self.assertNotIn("src/config.ts", json.dumps(findings))
        self.assertEqual(self.evaluate(b"src/config.js", content), [])

    def test_ts_typed_negative_boundaries_and_comment_lines(self):
        content = (
            b"// const apiKey: string = '" + MARKER + b"';\n"
            b"/*\n"
            b"const apiKey: string = '" + MARKER + b"';\n"
            b"*/\n"
            b"const apiKey: number = '" + MARKER + b"';\n"
            b"const apiKey: string | undefined = '" + MARKER + b"';\n"
            b"const apiKey: string = process.env.API_KEY;\n"
            b"const apiKey: string = 'your_placeholder_value';\n"
            b"const apiKey: string = '" + MARKER + b"'; // comment\n"
            b"const apiKey: string = '" + MARKER + b"';\n"
        )
        findings = self.evaluate(b"src/config.ts", content)
        # Trailing // comments are now supported literal candidates, not negatives.
        self.assertEqual(len(findings), 2)
        self.assertEqual([f["metadata"]["line"] for f in findings], [9, 10])
        self.assertTrue(all(f["metadata"]["pattern"] == "ts-typed-variable-declaration"
                            for f in findings))
        self.assertNotIn(MARKER.decode(), json.dumps(findings))

    def test_false_positive_boundaries(self):
        content = (
            b"// const apiKey = '" + MARKER + b"';\n"
            b"const password = 'your_password_placeholder';\n"
            b"let authToken = process.env.AUTH_TOKEN;\n"
            b"const apiKey = 'short';\n"
            b"const apiKey = '" + MARKER + b"'; // synthetic inline comment\n"
            b"function fn() { const apiKey = '" + MARKER + b"'; }\n"
            b"const apiKey: number = '" + MARKER + b"';\n"
        )
        findings = self.evaluate(b"config.ts", content)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["line"], 5)
        self.assertEqual(findings[0]["metadata"]["pattern"], "js-variable-declaration")
        self.assertNotIn(MARKER.decode(), json.dumps(findings))

    def test_standalone_block_comments_are_not_candidates(self):
        content = (
            b"/*\n"
            b"const apiKey = '" + MARKER + b"';\n"
            b"password = '" + MARKER + b"'\n"
            b"*/\n"
            b"/**\n"
            b"export const password = '" + MARKER + b"';\n"
            b"*/\n"
            b"const authToken = '" + MARKER + b"';\n"
        )
        for path in (b"src/config.js", b"src/config.ts"):
            with self.subTest(path=path):
                findings = self.evaluate(path, content)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0]["metadata"]["line"], 8)
                self.assertEqual(findings[0]["metadata"]["pattern"], "js-variable-declaration")
                self.assertNotIn(MARKER.decode(), json.dumps(findings))

    def test_unterminated_standalone_block_comment_is_excluded(self):
        content = b"/*\nconst apiKey = '" + MARKER + b"';\n"
        self.assertEqual(self.evaluate(b"config.js", content), [])

    def test_block_comment_marker_inside_source_string_is_not_an_opener(self):
        content = (
            b"const marker = '/*';\n"
            b"const password = '" + MARKER + b"';\n"
        )
        findings = self.evaluate(b"config.ts", content)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["line"], 2)

    def test_source_scope_is_js_ts_jsx_tsx_only(self):
        content = b"const secretKey = '" + MARKER + b"';\n"
        for path in (b"src/config.js", b"src/config.ts", b"src/config.jsx", b"src/config.tsx"):
            with self.subTest(path=path):
                self.assertEqual(len(self.evaluate(path, content)), 1)
        for path in (b"config.py", b"config.json", b".env", b"config.ini", b"config.mjs"):
            with self.subTest(path=path):
                self.assertEqual(self.evaluate(path, content), [])

    def test_existing_quoted_assignments_remain_supported(self):
        content = b"password = '" + MARKER + b"'\nconst apiKey = '" + MARKER + b"';\n"
        findings = self.evaluate(b"config.js", content)
        self.assertEqual(
            [f["metadata"]["pattern"] for f in findings],
            ["quoted-assignment", "js-variable-declaration"],
        )


@unittest.skipUnless(shutil.which("git"), "Git is required")
class JsVariableGitFixtureTests(unittest.TestCase):
    def test_staged_index_bytes_not_worktree_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            source = root / "config.ts"
            source.write_bytes(b"export const apiKey = '" + MARKER + b"';\n")
            subprocess.run(["git", "-C", str(root), "add", "--", "config.ts"], check=True)
            source.write_bytes(b"export const apiKey = 'your_placeholder_value';\n")
            findings = run_secret_assignment_checks(
                create_context(root, staged=True), staged_only=True
            )
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["metadata"]["pattern"], "js-variable-declaration")
            self.assertNotIn(MARKER.decode(), json.dumps(findings))
            subprocess.run(
                ["git", "-C", str(root), "-c", "user.name=Fixture",
                 "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "synthetic baseline"],
                check=True,
            )
            self.assertEqual(
                run_secret_assignment_checks(
                    create_context(root, staged=True), staged_only=True
                ),
                [],
            )


if __name__ == "__main__":
    unittest.main()
