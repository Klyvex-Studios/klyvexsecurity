"""Reject non-byte Git stdout without trusting or leaking adapter output."""
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners import index_blobs


class NonByteIndexStreamRegression(unittest.TestCase):
    def test_nonbyte_stdout_fails_closed_and_reaps_child(self):
        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        for invalid in ("PRIVATE_INDEX_DATA", bytearray(b"data"), None):
            with self.subTest(type=type(invalid).__name__):
                process = Mock()
                process.returncode = 0
                process.stdout.read.return_value = invalid
                with patch.object(index_blobs.os, "name", "nt"), \
                     patch.object(index_blobs.subprocess, "Popen", return_value=process), \
                     patch.object(index_blobs.threading, "Thread", InlineThread):
                    with self.assertRaises(CodeGuardError) as caught:
                        index_blobs._read_index_output(".")
                self.assertEqual(
                    str(caught.exception),
                    "Unable to enumerate local Git-index objects.",
                )
                self.assertNotIn("PRIVATE_INDEX_DATA", str(caught.exception))
                process.wait.assert_called()
                process.stdout.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
