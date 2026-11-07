"""Regression: failed reader-thread startup must not orphan the Git subprocess."""
import io
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners.index_blobs import _read_index_output


class ReaderThreadStartupTests(unittest.TestCase):
    def test_failed_start_sanitizes_error_and_reaps_child(self):
        process = Mock()
        process.pid = 314159
        process.stdout = io.BytesIO(b"private-path")
        process.poll.return_value = None
        process.wait.return_value = 0

        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=process):
            with patch("codeguard.scanners.index_blobs.threading.Thread.start",
                       side_effect=RuntimeError("private-thread-error")):
                with patch("codeguard.scanners.index_blobs.os.killpg") as killpg:
                    with self.assertRaises(CodeGuardError) as raised:
                        _read_index_output(".")
        self.assertNotIn("private-thread-error", str(raised.exception))
        self.assertNotIn("private-path", str(raised.exception))
        if __import__("os").name == "posix":
            killpg.assert_called_once()
        process.wait.assert_called()
        self.assertFalse(process.stdout.closed)  # Unstarted reader cannot own the stream.


if __name__ == "__main__":
    unittest.main()
