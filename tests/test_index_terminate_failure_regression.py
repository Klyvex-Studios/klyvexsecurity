"""Regression: cleanup errors must not replace sanitized reader failures."""
import threading
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners.index_blobs import _read_index_output


class IndexTerminateFailureTests(unittest.TestCase):
    def test_kill_runtime_error_does_not_mask_thread_start_failure(self):
        process = Mock()
        process.pid = None
        process.poll.return_value = None
        process.kill.side_effect = RuntimeError("PRIVATE_KILL_MARKER")
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=process), patch.object(threading.Thread, "start", side_effect=RuntimeError("PRIVATE_START_MARKER")):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output("/synthetic/repository")
        self.assertEqual(str(caught.exception), "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        process.kill.assert_called()
        process.wait.assert_called()


if __name__ == "__main__":
    unittest.main()
