"""Bounded staged Git filename enumeration tests (Issue #5, partial)."""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codeguard.cli import EXIT_CONFIG, EXIT_OK, main
from codeguard.core import (
    CodeGuardError, _bounded_staged_output, staged_paths_for,
)


@unittest.skipUnless(shutil.which("git"), "Git is required")
class BoundedStagedPathsTests(unittest.TestCase):
    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def stage(self, name: str) -> None:
        (self.root / name).write_text("SYNTHETIC_ONLY", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", "--", name], check=True)

    def invoke(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            status = main(["staged", "--project", str(self.root), "--format", "json"])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_empty_stage_and_deterministic_index_filenames(self):
        self.assertEqual(staged_paths_for(self.root), ())
        self.stage(".env.production")
        self.stage("readme.txt")
        self.assertEqual(staged_paths_for(self.root), (".env.production", "readme.txt"))
        self.assertEqual(staged_paths_for(self.root), staged_paths_for(self.root))
        status, output, errors = self.invoke()
        self.assertEqual(status, EXIT_OK)
        self.assertEqual(json.loads(output)["staged_file_count"], 2)
        self.assertNotIn(".env.production", output + errors)

    def test_staged_index_not_worktree(self):
        self.stage(".env.production")
        (self.root / ".env.production").unlink()
        self.assertEqual(staged_paths_for(self.root), (".env.production",))
        status, output, errors = self.invoke()
        self.assertEqual(status, EXIT_OK)
        self.assertEqual(json.loads(output)["staged_file_count"], 1)
        self.assertNotIn(".env.production", output + errors)

    def test_output_limit_fails_closed_and_redacts_paths(self):
        self.stage(".env.production")
        with patch("codeguard.core.MAX_STAGED_PATH_OUTPUT_BYTES", 1):
            with self.assertRaisesRegex(CodeGuardError, "supported output limit"):
                staged_paths_for(self.root)
            status, output, errors = self.invoke()
        self.assertEqual(status, EXIT_CONFIG)
        self.assertEqual(output, "")
        self.assertIn("supported output limit", errors)
        self.assertNotIn(".env.production", errors)
        self.assertNotIn("Traceback", errors)

    def test_record_limit_fails_closed(self):
        self.stage(".env.production")
        self.stage("readme.txt")
        with patch("codeguard.core.MAX_STAGED_PATH_RECORDS", 1):
            with self.assertRaisesRegex(CodeGuardError, "supported record limit"):
                staged_paths_for(self.root)
            status, output, errors = self.invoke()
        self.assertEqual(status, EXIT_CONFIG)
        self.assertEqual(output, "")
        self.assertNotIn(".env.production", errors)

    def test_subprocess_launch_failure_is_sanitized(self):
        with patch(
            "codeguard.core.subprocess.Popen",
            side_effect=OSError("SYNTHETIC_PRIVATE_DIAGNOSTIC"),
        ):
            with self.assertRaises(CodeGuardError) as raised:
                _bounded_staged_output(self.root)
        self.assertIn("working Git installation", str(raised.exception))
        self.assertNotIn("SYNTHETIC_PRIVATE_DIAGNOSTIC", str(raised.exception))

    def test_truncated_git_output_is_rejected(self):
        with patch("codeguard.core._bounded_staged_output", return_value=b"partial"):
            with self.assertRaisesRegex(CodeGuardError, "Malformed local staged"):
                staged_paths_for(self.root)


    def test_empty_nul_records_fail_closed_without_leaking_paths(self):
        # A valid -z inventory has one nonempty path per NUL terminator.
        # Dropping empty records could silently omit an invalid entry.
        malformed = (
            b"\\0",
            b"\\0.env.production\\0",
            b"readme.txt\\0\\0.env.production\\0",
            b"readme.txt\\0\\0",
        )
        for output in malformed:
            with self.subTest(output=repr(output)):
                with patch("codeguard.core._bounded_staged_output", return_value=output):
                    with self.assertRaisesRegex(CodeGuardError, "Malformed local staged"):
                        staged_paths_for(self.root)
                    status, stdout, stderr = self.invoke()
                self.assertEqual(status, EXIT_CONFIG)
                self.assertEqual(stdout, "")
                self.assertIn("Malformed local staged", stderr)
                self.assertNotIn(".env.production", stderr)
                self.assertNotIn("Traceback", stderr)

    def test_well_formed_single_nul_record_remains_valid(self):
        with patch("codeguard.core._bounded_staged_output", return_value=b"readme.txt\\0"):
            self.assertEqual(staged_paths_for(self.root), ("readme.txt",))


if __name__ == "__main__":
    unittest.main()
