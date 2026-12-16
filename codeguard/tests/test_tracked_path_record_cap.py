"""Synthetic record-count bounds for Git-tracked path enumeration (Issue #5)."""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from codeguard.cli import EXIT_INTERNAL, EXIT_OK, main
from codeguard.core import CodeGuardError
from codeguard.scanners.git_paths import _tracked_paths


@unittest.skipUnless(shutil.which("git"), "Git is required")
class TrackedPathRecordCapTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def mock_git_output(self, payload: bytes):
        process = Mock()
        process.stdout = io.BytesIO(payload)
        process.poll.return_value = 0
        process.wait.return_value = 0
        process.returncode = 0
        return patch("codeguard.scanners.git_paths.subprocess.Popen", return_value=process)

    def invoke(self, command: str):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main([command, "--project", str(self.root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_exact_limit_and_empty_inventory_remain_valid(self):
        for payload, expected in (
            (b"", ()),
            (b"readme.txt\0", (b"readme.txt",)),
            (b".env.production\0readme.txt\0", (b".env.production", b"readme.txt")),
        ):
            with self.subTest(payload=payload):
                with patch("codeguard.scanners.git_paths.MAX_TRACKED_PATH_RECORDS", 2):
                    with self.mock_git_output(payload):
                        self.assertEqual(_tracked_paths(self.root), expected)

    def test_over_limit_rejected_before_path_tuple_materialization(self):
        payload = b".env.production\0readme.txt\0customer_export.csv\0"
        with patch("codeguard.scanners.git_paths.MAX_TRACKED_PATH_RECORDS", 2):
            with self.mock_git_output(payload):
                with self.assertRaisesRegex(CodeGuardError, "supported record limit") as error:
                    _tracked_paths(self.root)
        self.assertNotIn(".env.production", str(error.exception))
        self.assertNotIn("customer_export.csv", str(error.exception))

    def test_scan_fails_closed_without_paths_or_partial_json(self):
        names = (".env.production", "readme.txt", "customer_export.csv")
        for name in names:
            (self.root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", "--", *names], check=True)
        with patch("codeguard.scanners.git_paths.MAX_TRACKED_PATH_RECORDS", 2):
            status, output, errors = self.invoke("scan")
        self.assertEqual(status, EXIT_INTERNAL)
        self.assertEqual(output, "")
        self.assertIn("scanner failed", errors)
        self.assertNotIn("Traceback", errors)
        for name in names:
            self.assertNotIn(name, errors)

        # The cap is scoped to tracked enumeration; staged mode uses its own
        # independent bounded reader and still handles the same Git index.
        with patch("codeguard.scanners.git_paths.MAX_TRACKED_PATH_RECORDS", 2):
            status, output, errors = self.invoke("staged")
        self.assertEqual(status, EXIT_OK)
        self.assertEqual(errors, "")
        self.assertEqual(json.loads(output)["staged_file_count"], len(names))
        for name in names:
            self.assertNotIn(name, output)


if __name__ == "__main__":
    unittest.main()
