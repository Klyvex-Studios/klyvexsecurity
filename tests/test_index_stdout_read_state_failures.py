"""Regression: reader-thread state failures are captured, not uncaught."""
import threading
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners.index_blobs import _read_index_output


class IndexStdoutReadStateFailureTests(unittest.TestCase):
    def test_reader_state_errors_are_sanitized_and_join_cleanup_path(self):
        for error_type in (RuntimeError, TypeError):
            with self.subTest(error_type=error_type.__name__):
                process = Mock()
                process.pid = None  # Synthetic child: no POSIX group to signal.
                process.poll.return_value = None
                process.stdout.read.side_effect = error_type("PRIVATE_READER_MARKER")
                unexpected_thread_errors = []
                with patch(
                    "codeguard.scanners.index_blobs.subprocess.Popen",
                    return_value=process,
                ), patch.object(
                    threading, "excepthook",
                    side_effect=unexpected_thread_errors.append,
                ):
                    with self.assertRaises(CodeGuardError) as caught:
                        _read_index_output("/synthetic/repository")
                self.assertEqual(
                    str(caught.exception),
                    "Unable to enumerate local Git-index objects.",
                )
                self.assertNotIn("PRIVATE_READER_MARKER", str(caught.exception))
                self.assertEqual(unexpected_thread_errors, [])
                process.kill.assert_called_once()
                process.wait.assert_called_once()
                process.stdout.close.assert_called_once()

    def test_subprocess_launch_state_and_argument_errors_are_sanitized(self):
        import traceback

        for error_type in (OSError, ValueError, TypeError, RuntimeError):
            with self.subTest(error_type=error_type.__name__):
                with patch(
                    "codeguard.scanners.index_blobs.subprocess.Popen",
                    side_effect=error_type("PRIVATE_LAUNCH_MARKER"),
                ):
                    with self.assertRaises(CodeGuardError) as caught:
                        _read_index_output("/synthetic/repository")
                self.assertEqual(
                    str(caught.exception),
                    "Unable to enumerate local Git-index objects.",
                )
                self.assertIsNone(caught.exception.__cause__)
                self.assertNotIn(
                    "PRIVATE_LAUNCH_MARKER",
                    "".join(traceback.format_exception(caught.exception)),
                )



if __name__ == "__main__":
    unittest.main()
