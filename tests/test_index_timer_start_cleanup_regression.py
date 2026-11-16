"""Failure injection: reader thread startup must not leak a Git child."""
import unittest
import traceback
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
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("SYNTHETIC_PRIVATE_MARKER", "".join(traceback.format_exception(caught.exception)))
        process.kill.assert_called_once()
        process.wait.assert_called_once()
        # The worker never started, so closing its pipe cannot race a reader.
        process.stdout.close.assert_not_called()


    def test_stdout_close_error_is_sanitized_after_successful_read(self):
        process = Mock()
        process.pid = None
        process.returncode = 0
        process.poll.return_value = 0
        process.stdout.read.return_value = b""
        process.stdout.close.side_effect = OSError("SYNTHETIC_PRIVATE_MARKER")

        class ImmediateWorker:
            def __init__(self, target, daemon):
                self.target = target

            def start(self):
                self.target()

        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread",
                   side_effect=ImmediateWorker):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output("/synthetic/repository")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("SYNTHETIC_PRIVATE_MARKER", str(caught.exception))
        process.wait.assert_called_once()
        process.stdout.close.assert_called_once()


    def test_stdout_close_runtime_failure_is_sanitized(self):
        process = Mock()
        process.pid = None
        process.returncode = 0
        process.poll.return_value = 0
        process.stdout.read.return_value = b""
        process.stdout.close.side_effect = RuntimeError("SYNTHETIC_PRIVATE_MARKER")

        class ImmediateWorker:
            def __init__(self, target, daemon):
                self.target = target

            def start(self):
                self.target()

        with (patch("codeguard.scanners.index_blobs.subprocess.Popen",
                    return_value=process),
              patch("codeguard.scanners.index_blobs.threading.Thread",
                    side_effect=ImmediateWorker)):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output("/synthetic/repository")
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertNotIn("SYNTHETIC_PRIVATE_MARKER",
                         "".join(traceback.format_exception(caught.exception)))
        process.stdout.close.assert_called_once()

    def test_non_binary_stdout_fails_closed_and_cleans_up(self):
        for invalid in ("not bytes", None, bytearray(b"")):
            with self.subTest(output_type=type(invalid).__name__):
                process = Mock()
                process.pid = None
                process.returncode = 0
                process.poll.return_value = 0
                process.stdout.read.return_value = invalid

                class ImmediateWorker:
                    def __init__(self, target, daemon):
                        self.target = target

                    def start(self):
                        self.target()

                with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                           return_value=process), \
                     patch("codeguard.scanners.index_blobs.threading.Thread",
                           side_effect=ImmediateWorker):
                    with self.assertRaisesRegex(
                        CodeGuardError, "Unable to enumerate local Git-index objects"
                    ):
                        _read_index_output("/synthetic/repository")
                process.stdout.close.assert_called_once()
                process.wait.assert_not_called()


if __name__ == "__main__":
    unittest.main()
