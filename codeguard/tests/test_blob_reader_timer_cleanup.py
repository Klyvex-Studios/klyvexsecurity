"""Deterministic cleanup regression for bounded Git-index blob reads."""
from __future__ import annotations

import subprocess
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError, ScanContext
from codeguard.scanners.blob_reader import read_index_blob
from codeguard.scanners.index_blobs import IndexBlob


class BlobReaderTimerCleanupTests(unittest.TestCase):
    def test_timer_start_failure_cancels_constructed_timer_and_reaps_child(self):
        process = Mock()
        process.pid = 12345
        process.returncode = None
        timer = Mock()
        timer.daemon = False

        context = ScanContext(root=Path("."), git_root=Path("."), staged_paths=())
        entry = IndexBlob(b"safe.txt", "0" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Event",
                   return_value=Mock()), \
             patch("codeguard.scanners.blob_reader.threading.Timer",
                   return_value=timer), \
             patch("codeguard.scanners.blob_reader.time.monotonic",
                   return_value=100.0), \
             patch("codeguard.scanners.blob_reader.os.name", "nt"):
            timer.start.side_effect = RuntimeError("PRIVATE_TIMER_START")
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(context, entry)

        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called_once_with(timeout=1)
        process.stdout.close.assert_called_once()

    def test_timer_start_os_and_value_errors_are_sanitized(self):
        # Timer.start() can fail with adapter-specific OSError/ValueError.
        # The reader must still cancel the constructed timer, reap Git, and
        # expose only the fixed scanner diagnostic.
        for error in (OSError("PRIVATE_TIMER_OS"), ValueError("PRIVATE_TIMER_VALUE")):
            with self.subTest(error=type(error).__name__):
                process = Mock()
                process.pid = 12345
                process.returncode = None
                timer = Mock()
                timer.start.side_effect = error
                context = ScanContext(root=Path("."), git_root=Path("."), staged_paths=())
                entry = IndexBlob(b"safe.txt", "0" * 40)
                with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \\
                     patch("codeguard.scanners.blob_reader.threading.Event", return_value=Mock()), \\
                     patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \\
                     patch("codeguard.scanners.blob_reader.time.monotonic", return_value=100.0), \\
                     patch("codeguard.scanners.blob_reader.os.name", "nt"):
                    with self.assertRaises(CodeGuardError) as caught:
                        read_index_blob(context, entry)
                self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
                self.assertIsNone(caught.exception.__cause__)
                self.assertTrue(caught.exception.__suppress_context__)
                timer.cancel.assert_called_once()
                process.kill.assert_called()
                process.wait.assert_called_once_with(timeout=1)
                process.stdout.close.assert_called_once()

    def test_timer_start_subprocess_error_is_sanitized(self):
        process = Mock()
        process.pid = 12345
        process.returncode = None
        timer = Mock()

        context = ScanContext(root=Path("."), git_root=Path("."), staged_paths=())
        entry = IndexBlob(b"safe.txt", "0" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Event",
                   return_value=Mock()), \
             patch("codeguard.scanners.blob_reader.threading.Timer",
                   return_value=timer), \
             patch("codeguard.scanners.blob_reader.time.monotonic",
                   return_value=100.0), \
             patch("codeguard.scanners.blob_reader.os.name", "nt"):
            timer.start.side_effect = subprocess.SubprocessError("PRIVATE_TIMER_START")
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(context, entry)

        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_TIMER_START", str(caught.exception))
        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called_once_with(timeout=1)
        process.stdout.close.assert_called_once()

    def test_cleanup_wait_timeout_does_not_mask_timer_failure_or_skip_stdout_close(self):
        process = Mock()
        process.pid = 12345
        process.returncode = None
        process.wait.side_effect = subprocess.TimeoutExpired(cmd="git", timeout=1)
        timer = Mock()

        context = ScanContext(root=Path("."), git_root=Path("."), staged_paths=())
        entry = IndexBlob(b"safe.txt", "0" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Event",
                   return_value=Mock()), \
             patch("codeguard.scanners.blob_reader.threading.Timer",
                   return_value=timer), \
             patch("codeguard.scanners.blob_reader.time.monotonic",
                   return_value=100.0), \
             patch("codeguard.scanners.blob_reader.os.name", "nt"):
            timer.start.side_effect = RuntimeError("PRIVATE_TIMER_START")
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(context, entry)

        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertIsNone(caught.exception.__cause__)
        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called_once_with(timeout=1)
        process.stdout.close.assert_called_once()


    def test_timer_start_failure_with_missing_stdout_still_reaps_child(self):
        process = Mock()
        process.pid = 12345
        process.returncode = None
        process.stdout = None
        timer = Mock()

        context = ScanContext(root=Path("."), git_root=Path("."), staged_paths=())
        entry = IndexBlob(b"safe.txt", "0" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Event",
                   return_value=Mock()), \
             patch("codeguard.scanners.blob_reader.threading.Timer",
                   return_value=timer), \
             patch("codeguard.scanners.blob_reader.time.monotonic",
                   return_value=100.0), \
             patch("codeguard.scanners.blob_reader.os.name", "nt"):
            timer.start.side_effect = RuntimeError("PRIVATE_TIMER_START")
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(context, entry)

        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called_once_with(timeout=1)


    def test_timer_cancel_failure_does_not_mask_timer_start_failure(self):
        process = Mock()
        process.pid = 12345
        process.returncode = None
        timer = Mock()
        timer.cancel.side_effect = RuntimeError("PRIVATE_TIMER_CANCEL")

        context = ScanContext(root=Path("."), git_root=Path("."), staged_paths=())
        entry = IndexBlob(b"safe.txt", "0" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Event",
                   return_value=Mock()), \
             patch("codeguard.scanners.blob_reader.threading.Timer",
                   return_value=timer), \
             patch("codeguard.scanners.blob_reader.time.monotonic",
                   return_value=100.0), \
             patch("codeguard.scanners.blob_reader.os.name", "nt"):
            timer.start.side_effect = RuntimeError("PRIVATE_TIMER_START")
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(context, entry)

        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called_once_with(timeout=1)
        process.stdout.close.assert_called_once()


    def test_timer_cancel_failure_does_not_mask_successful_read(self):
        """Cleanup timer failures must not convert a valid read into an error."""
        process = Mock()
        process.pid = 12345
        process.returncode = 0
        timer = Mock()
        timer.cancel.side_effect = RuntimeError("PRIVATE_TIMER_CANCEL")
        context = ScanContext(root=Path("."), git_root=Path("."), staged_paths=())
        entry = IndexBlob(b"safe.txt", "0" * 40)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \\
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \\
             patch("codeguard.scanners.blob_reader.os.name", "nt"):
            process.stdout = Mock()
            process.stdout.read.side_effect = [b"safe-content", b""]
            result = read_index_blob(context, entry)
        self.assertEqual((result.status, result.content), ("read", b"safe-content"))
        timer.cancel.assert_called_once()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_timer_constructor_failure_still_cleans_up_spawned_child(self):
        """A Timer constructor failure must not strand the Git child or pipe."""
        process = Mock()
        process.pid = 12345
        process.returncode = None
        context = ScanContext(root=Path("."), git_root=Path("."), staged_paths=())
        entry = IndexBlob(b"safe.txt", "0" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Event",
                   return_value=Mock()), \
             patch("codeguard.scanners.blob_reader.threading.Timer",
                   side_effect=RuntimeError("PRIVATE_TIMER_CONSTRUCTOR")), \
             patch("codeguard.scanners.blob_reader.time.monotonic",
                   return_value=100.0), \
             patch("codeguard.scanners.blob_reader.os.name", "nt"):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(context, entry)

        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        process.kill.assert_called()
        process.wait.assert_called_once_with(timeout=1)
        process.stdout.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
