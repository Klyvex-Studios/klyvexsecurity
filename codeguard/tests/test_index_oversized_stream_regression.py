"""Regression: a nonconforming stdout adapter cannot bypass the index byte cap."""
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners import index_blobs


class OversizedStreamRegression(unittest.TestCase):
    def test_oversized_single_read_fails_closed_and_reaps(self):
        # Some mocked or nonstandard streams ignore read(n). The byte limit
        # must apply to actual returned bytes, not the requested read size.
        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        process = Mock()
        process.returncode = 0
        process.stdout.read.return_value = b"x" * (
            index_blobs.MAX_INDEX_OUTPUT_BYTES + 1
        )
        with patch.object(index_blobs.os, "name", "nt"), \
             patch.object(index_blobs.subprocess, "Popen", return_value=process), \
             patch.object(index_blobs.threading, "Thread", InlineThread):
            with self.assertRaisesRegex(
                CodeGuardError, "Git-index inventory exceeds the supported output limit"
            ):
                index_blobs._read_index_output(".")
        process.wait.assert_called()
        process.stdout.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
