"""Synthetic checks for bounded local Git-index command output."""
import io
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners.index_blobs import _read_index_output


class SizedReader(io.BytesIO):
    requested = None

    def read(self, size=-1):
        self.requested = size
        return super().read(size)


class BoundedIndexReaderTests(unittest.TestCase):
    def test_stdout_read_has_fixed_limit(self):
        proc = Mock()
        reader = SizedReader(b"x" * 100)
        proc.stdout = reader
        proc.poll.return_value = None
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
            with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", 8):
                with self.assertRaisesRegex(CodeGuardError, "supported output limit"):
                    _read_index_output(".")
        self.assertEqual(reader.requested, 9)
        proc.kill.assert_called()

    def test_timeout_is_a_sanitized_failure(self):
        proc = Mock()
        proc.stdout = io.BytesIO(b"")
        proc.poll.return_value = None
        proc.returncode = -9

        class ImmediateTimer:
            daemon = True

            def __init__(self, delay, callback):
                self.callback = callback

            def start(self):
                self.callback()

            def cancel(self):
                pass

        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
            with patch("codeguard.scanners.index_blobs.threading.Timer", ImmediateTimer):
                with self.assertRaisesRegex(CodeGuardError, "Unable to enumerate"):
                    _read_index_output(".")
        proc.kill.assert_called()


if __name__ == "__main__":
    unittest.main()
