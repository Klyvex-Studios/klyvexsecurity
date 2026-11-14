"""Deterministic regression: failed watchdog startup must reap Git children."""
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners.index_blobs import _read_index_output


class TimerStartupCleanupTests(unittest.TestCase):
    def test_timer_constructor_failure_reaps_child_and_sanitizes_error(self):
        process = Mock()
        process.poll.return_value = None
        process.stdout = Mock()
        process.wait.return_value = 0
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Timer",
                   side_effect=RuntimeError("SYNTHETIC_PRIVATE_MARKER")):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output("/synthetic/repository")
        self.assertNotIn("SYNTHETIC_PRIVATE_MARKER", str(caught.exception))
        process.kill.assert_called_once()
        process.wait.assert_called_once()
        process.stdout.close.assert_called_once()

    def test_timer_start_failure_reaps_child_and_sanitizes_error(self):
        process = Mock()
        process.poll.return_value = None
        process.stdout = Mock()
        process.wait.return_value = 0
        timer = Mock()
        timer.start.side_effect = RuntimeError("SYNTHETIC_PRIVATE_MARKER")
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Timer", return_value=timer):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output("/synthetic/repository")
        self.assertNotIn("SYNTHETIC_PRIVATE_MARKER", str(caught.exception))
        process.kill.assert_called_once()
        process.wait.assert_called_once()
        process.stdout.close.assert_called_once()
        timer.cancel.assert_called_once()


if __name__ == "__main__":
    unittest.main()
