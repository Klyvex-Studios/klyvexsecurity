"""Regression for invalid UTF-8 project configuration."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

from codeguard.cli import EXIT_CONFIG, main


class ConfigEncodingTests(unittest.TestCase):
    def test_invalid_utf8_is_config_error(self):
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, ".klyvex.toml").write_bytes(
                bytes([255, 254]) + b'[codeguard]\nfail_on = "high"\n'
            )
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = main(["scan", "--project", directory, "--format", "json"])
            self.assertEqual(status, EXIT_CONFIG)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("Unable to read or parse", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
