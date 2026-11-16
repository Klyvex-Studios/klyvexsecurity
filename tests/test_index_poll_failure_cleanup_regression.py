"""Regression for process.poll failures in Git-index cleanup."""
import threading
import traceback
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners.index_blobs import _read_index_output


class IndexPollCleanupFailureTests(unittest.TestCase):
    def test_poll_runtime_failure_does_not_leak_or_skip_cleanup(self):
        process = Mock()
        process.pid = None
        process.poll.side_effect = RuntimeError("PRIVATE_POLL_MARKER")
        process.wait.side_effect = RuntimeError("PRIVATE_WAIT_MARKER")
        process.kill.return_value = None
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=process), patch.object(
            threading.Thread, "start", side_effect=RuntimeError("PRIVATE_START_MARKER")
        ):
            try:
                _read_index_output("/synthetic/repository")
            except CodeGuardError as exc:
                self.assertEqual(str(exc), "Unable to enumerate local Git-index objects.")
                self.assertIsNone(exc.__cause__)
                rendered = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
                self.assertNotIn("PRIVATE_POLL_MARKER", rendered)
                self.assertNotIn("PRIVATE_WAIT_MARKER", rendered)
                self.assertNotIn("PRIVATE_START_MARKER", rendered)
            else:
                self.fail("Expected fail-closed CodeGuardError")
        process.kill.assert_called()
        process.wait.assert_called()


if __name__ == "__main__":
    unittest.main()
