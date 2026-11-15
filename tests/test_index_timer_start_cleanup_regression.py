"""Failure injection: reader thread startup must not leak a Git child."""
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners.index_blobs import _read_index_output


class ReaderThreadStartupCleanupTests(unittest.TestCase):
    def test_thread_start_failure_kills_child_and_sanitizes(self):
        process = Mock()
        process.pid = None
        process.poll.return_value = None
        process.stdout = Mock()
        process.wait.return_value = 0
        worker = Mock()
        worker.start.side_effect = RuntimeError("SYNTHETIC_PRIVATE_MARKER")
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread",
                   return_value=worker):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output("/synthetic/repository")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        process.kill.assert_called_once()
        process.wait.assert_called_once()
        # The worker never started, so closing its pipe cannot race a reader.
        process.stdout.close.assert_not_called()


if __name__ == "__main__":
    unittest.main()
