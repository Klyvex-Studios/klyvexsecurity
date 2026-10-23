"""Bounded, sanitized Git tracked-filename inventory regression tests (Issue #5)."""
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

from codeguard.cli import EXIT_INTERNAL, EXIT_OK, main
from codeguard.core import CodeGuardError, create_context
from codeguard.scanners.git_paths import _tracked_paths, run_git_path_checks


@unittest.skipUnless(shutil.which("git"), "Git is required")
class BoundedTrackedPathsTests(unittest.TestCase):
    def setUp(self):
        self.workspace = tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)
        self.root = Path(self.workspace.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def invoke(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(["scan", "--project", str(self.root), "--format", "json"])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_bounded_inventory_fails_closed_without_exposing_path(self):
        secret_path = ".env.production"
        (self.root / secret_path).write_text("SYNTHETIC_ONLY", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", secret_path], check=True)
        code, output, errors = self.invoke()
        self.assertEqual(code, EXIT_OK)
        self.assertTrue(json.loads(output)["finding_count"] >= 1)
        self.assertNotIn(secret_path, output + errors)

        with patch("codeguard.scanners.git_paths.MAX_TRACKED_PATH_OUTPUT_BYTES", 1):
            with self.assertRaises(CodeGuardError) as raised:
                _tracked_paths(self.root)
            code, output, errors = self.invoke()
        self.assertIn("supported output limit", str(raised.exception))
        # ScannerRegistry intentionally converts scanner-origin exceptions to
        # a generic internal error, preventing disclosure of arbitrary paths.
        self.assertEqual(code, EXIT_INTERNAL)
        self.assertEqual(output, "")
        self.assertIn("scanner failed", errors)
        self.assertNotIn(secret_path, errors)
        self.assertNotIn("Traceback", errors)

    def test_subprocess_start_failure_is_sanitized(self):
        # Patch only while calling the reader directly: subprocess.run used by
        # project discovery also relies on the global subprocess.Popen symbol.
        with patch(
            "codeguard.scanners.git_paths.subprocess.Popen",
            side_effect=OSError("SYNTHETIC_PRIVATE_DIAGNOSTIC"),
        ):
            with self.assertRaises(CodeGuardError) as raised:
                _tracked_paths(self.root)
        self.assertIn("Unable to enumerate Git-tracked", str(raised.exception))
        self.assertNotIn("SYNTHETIC_PRIVATE_DIAGNOSTIC", str(raised.exception))

    def test_malformed_nul_delimited_inventory_fails_closed(self):
        # Simulate Git stdout rather than relying on impossible real Git names.
        from unittest.mock import Mock

        cases = (
            (b".env.production", False),
            (b".env.production\0partial", False),
            (b".env.production\0\0", False),
            (b"\0", False),
            (b"\0.env.production\0", False),
            (b".env.production\0", True),
            (b"", True),
        )
        for payload, valid in cases:
            with self.subTest(payload=payload):
                process = Mock()
                process.stdout = io.BytesIO(payload)
                process.poll.return_value = 0
                process.wait.return_value = 0
                process.returncode = 0
                with patch(
                    "codeguard.scanners.git_paths.subprocess.Popen",
                    return_value=process,
                ):
                    if valid:
                        expected = (b".env.production",) if payload else ()
                        self.assertEqual(_tracked_paths(self.root), expected)
                    else:
                        with self.assertRaises(CodeGuardError) as raised:
                            _tracked_paths(self.root)
                        self.assertIn("Malformed Git-tracked", str(raised.exception))
                        self.assertNotIn(".env.production", str(raised.exception))

    def test_tracked_index_paths_survive_worktree_removal(self):
        file = self.root / ".env.production"
        file.write_text("SYNTHETIC_ONLY", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.root), "add", ".env.production"], check=True)
        file.unlink()
        findings = run_git_path_checks(create_context(self.root))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "KLY-GIT-001")
        self.assertNotIn(".env.production", str(findings))


if __name__ == "__main__":
    unittest.main()
