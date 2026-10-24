"""Synthetic JSX/TSX Git-index credential candidate extension (partial Issue #5)."""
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

MARKER = b"SYNTHETIC_JSX_TSX_CREDENTIAL_VALUE_123456"


class JsxTsxCandidateTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))

    def evaluate(self, path: bytes, content: bytes):
        entry = IndexBlob(path, "a" * 40)
        with patch("codeguard.scanners.secret_assignments.regular_index_blobs",
                   return_value=(entry,)):
            with patch("codeguard.scanners.secret_assignments.read_index_blob",
                       return_value=BlobRead("read", content)):
                return run_secret_assignment_checks(self.context)

    def test_jsx_tsx_plain_literals_and_trailing_comments(self):
        content = (
            b"const apiKey = '" + MARKER + b"'; // synthetic note\n"
            b"export let authToken = \"" + MARKER + b"\";\r\n"
        )
        for path in (b"src/config.jsx", b"src/config.tsx", b"src/CONFIG.JSX"):
            with self.subTest(path=path):
                findings = self.evaluate(path, content)
                self.assertEqual(len(findings), 2)
                self.assertEqual([f["metadata"]["line"] for f in findings], [1, 2])
                self.assertEqual(
                    [f["metadata"]["pattern"] for f in findings],
                    ["js-variable-declaration"] * 2,
                )
                self.assertTrue(all(f["confidence"] == "possible" for f in findings))
                self.assertEqual(findings, self.evaluate(path, content))
                output = json.dumps(findings)
                self.assertNotIn(MARKER.decode(), output)
                self.assertNotIn(path.decode(), output)
                self.assertNotIn("synthetic note", output)

    def test_typescript_annotation_is_tsx_only(self):
        content = b"export const password: string = '" + MARKER + b"'; // synthetic\n"
        findings = self.evaluate(b"src/config.tsx", content)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["metadata"]["pattern"],
                         "ts-typed-variable-declaration")
        self.assertEqual(self.evaluate(b"src/config.jsx", content), [])
        self.assertNotIn(MARKER.decode(), json.dumps(findings))

    def test_static_templates_and_block_comments_stay_suppressed(self):
        content = (
            b"const guide = `\n"
            b"api_key = '" + MARKER + b"'\n"
            b"`;\n"
            b"/*\n"
            b"const password = '" + MARKER + b"';\n"
            b"*/\n"
            b"const password = '" + MARKER + b"';\n"
        )
        for path in (b"guide.jsx", b"guide.tsx"):
            with self.subTest(path=path):
                findings = self.evaluate(path, content)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0]["metadata"]["line"], 7)
                self.assertNotIn(MARKER.decode(), json.dumps(findings))

    def test_expressions_placeholders_and_unsupported_suffixes(self):
        content = (
            b"// const apiKey = '" + MARKER + b"';\n"
            b"const apiKey = process.env.API_KEY;\n"
            b"const apiKey = 'your_placeholder_value';\n"
            b"const apiKey = '" + MARKER + b"';\n"
        )
        for path in (b"src/config.jsx", b"src/config.tsx"):
            with self.subTest(path=path):
                findings = self.evaluate(path, content)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0]["metadata"]["line"], 4)
        for path in (b"config.mjs", b"config.cjs", b"config.json", b"config.jsx.map"):
            with self.subTest(path=path):
                self.assertEqual(self.evaluate(path, content), [])


@unittest.skipUnless(shutil.which("git"), "Git is required")
class JsxTsxStagedIndexTests(unittest.TestCase):
    def test_staged_tsx_bytes_not_worktree_and_post_commit_exclusion(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            source = root / "config.tsx"
            source.write_bytes(
                b"const apiKey: string = '" + MARKER + b"'; // staged\n"
            )
            subprocess.run(["git", "-C", str(root), "add", "--", "config.tsx"],
                           check=True)
            source.write_bytes(
                b"const apiKey: string = 'your_placeholder_value';\n"
            )
            staged = run_secret_assignment_checks(
                create_context(root, staged=True), staged_only=True
            )
            self.assertEqual(len(staged), 1)
            self.assertEqual(staged[0]["metadata"]["line"], 1)
            self.assertNotIn(MARKER.decode(), json.dumps(staged))
            self.assertNotIn("config.tsx", json.dumps(staged))
            subprocess.run([
                "git", "-C", str(root), "-c", "user.name=Fixture",
                "-c", "user.email=fixture@example.invalid", "commit",
                "-qm", "synthetic baseline",
            ], check=True)
            self.assertEqual(run_secret_assignment_checks(
                create_context(root, staged=True), staged_only=True
            ), [])


if __name__ == "__main__":
    unittest.main()
