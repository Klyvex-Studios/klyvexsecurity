"""Regression: failed timeout-timer startup must reap the spawned Git process."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners import blob_reader


class TimerStartupCleanupTests(unittest.TestCase):
    def test_child_wait_uses_remaining_read_deadline(self):
        # A slow stdout reader must not receive a fresh full Git timeout
        # when waiting for the child to exit.
        process = Mock()
        process.poll.return_value = None
        process.stdout.read.side_effect = [b"ok", b""]
        process.returncode = 0
        timer = Mock()
        entry = SimpleNamespace(object_id="a" * 40)
        context = SimpleNamespace(git_root=Path(tempfile.gettempdir()))
        with (
            patch.object(blob_reader.os, "name", "nt"),
            patch.object(blob_reader, "IndexBlob", SimpleNamespace),
            patch.object(blob_reader.subprocess, "Popen", return_value=process),
            patch.object(blob_reader.threading, "Timer", return_value=timer),
            patch.object(blob_reader, "GIT_TIMEOUT_SECONDS", 1.0),
            patch.object(blob_reader.time, "monotonic",
                         side_effect=[100.0] + [100.75] * 6),
        ):
            result = blob_reader.read_index_blob(context, entry)
        self.assertEqual(result.content, b"ok")
        # First wait is the read-path wait; cleanup may wait again.
        self.assertAlmostEqual(process.wait.call_args_list[0].kwargs["timeout"], 0.25)
        process.stdout.close.assert_called_once_with()

    def test_failed_timer_start_reaps_child_and_closes_stdout(self):
        process = Mock()
        process.poll.return_value = None
        process.stdout = Mock()
        timer = Mock()
        timer.start.side_effect = RuntimeError("synthetic timer failure")
        entry = SimpleNamespace(object_id="a" * 40)
        context = SimpleNamespace(git_root=Path(tempfile.gettempdir()))
        with (
            patch.object(blob_reader, "IndexBlob", SimpleNamespace),
            patch.object(blob_reader.subprocess, "Popen", return_value=process),
            patch.object(blob_reader.threading, "Timer", return_value=timer),
        ):
            with self.assertRaisesRegex(CodeGuardError, "Unable to read local Git-index blob"):
                blob_reader.read_index_blob(context, entry)
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=1)
        process.stdout.close.assert_called_once_with()
        # A failed start may have scheduled its callback before raising.
        # Cancellation is required even when start() does not return.
        timer.cancel.assert_called_once_with()

    def test_missing_timer_start_method_still_reaps_child(self):
        # A damaged timer adapter may have no start() method at all.
        process = Mock()
        process.poll.return_value = None
        timer = Mock()
        del timer.start
        entry = SimpleNamespace(object_id="a" * 40)
        context = SimpleNamespace(git_root=Path(tempfile.gettempdir()))
        with (
            patch.object(blob_reader, "IndexBlob", SimpleNamespace),
            patch.object(blob_reader.subprocess, "Popen", return_value=process),
            patch.object(blob_reader.threading, "Timer", return_value=timer),
        ):
            with self.assertRaises(CodeGuardError) as raised:
                blob_reader.read_index_blob(context, entry)
        self.assertEqual(str(raised.exception), "Unable to read local Git-index blob.")
        timer.cancel.assert_called_once_with()
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=1)
        process.stdout.close.assert_called_once_with()

    def test_failed_timer_construction_reaps_child_and_closes_stdout(self):
        process = Mock()
        process.poll.return_value = None
        process.stdout = Mock()
        entry = SimpleNamespace(object_id="a" * 40)
        context = SimpleNamespace(git_root=Path(tempfile.gettempdir()))
        with (
            patch.object(blob_reader, "IndexBlob", SimpleNamespace),
            patch.object(blob_reader.subprocess, "Popen", return_value=process),
            patch.object(
                blob_reader.threading, "Timer",
                side_effect=RuntimeError("synthetic private timer constructor failure"),
            ),
        ):
            with self.assertRaisesRegex(CodeGuardError, "^Unable to read local Git-index blob\\.$") as raised:
                blob_reader.read_index_blob(context, entry)
        self.assertNotIn("synthetic private", str(raised.exception))
        process.kill.assert_called_once_with()
        process.wait.assert_called_once_with(timeout=1)
        process.stdout.close.assert_called_once_with()


    def test_timer_cancel_value_and_os_errors_do_not_skip_cleanup(self):
        # Timer implementations may fail with non-RuntimeError exceptions.
        # These errors must never leave the spawned Git process or pipe open.
        for error_type in (ValueError, OSError):
            with self.subTest(error=error_type.__name__):
                process = Mock()
                process.poll.return_value = None
                process.stdout = Mock()
                process.stdout.read.side_effect = [b"ok", b""]
                process.returncode = 0
                timer = Mock()
                timer.cancel.side_effect = error_type("private cancellation detail")
                entry = SimpleNamespace(object_id="a" * 40)
                context = SimpleNamespace(git_root=Path(tempfile.gettempdir()))
                with (
                    patch.object(blob_reader.os, "name", "nt"),
                    patch.object(blob_reader, "IndexBlob", SimpleNamespace),
                    patch.object(blob_reader.subprocess, "Popen", return_value=process),
                    patch.object(blob_reader.threading, "Timer", return_value=timer),
                ):
                    result = blob_reader.read_index_blob(context, entry)
                self.assertEqual(result.content, b"ok")
                timer.cancel.assert_called_once_with()
                process.kill.assert_called_once_with()
                process.wait.assert_called()
                process.stdout.close.assert_called_once_with()

    def test_failed_timer_cancel_still_reaps_child_and_closes_stdout(self):
        process = Mock()
        process.poll.return_value = None
        process.stdout = Mock()
        process.stdout.read.side_effect = [b"ok", b""]
        process.returncode = 0
        timer = Mock()
        timer.cancel.side_effect = RuntimeError("synthetic private cancel failure")
        entry = SimpleNamespace(object_id="a" * 40)
        context = SimpleNamespace(git_root=Path(tempfile.gettempdir()))
        with (
            patch.object(blob_reader.os, "name", "nt"),
            patch.object(blob_reader, "IndexBlob", SimpleNamespace),
            patch.object(blob_reader.subprocess, "Popen", return_value=process),
            patch.object(blob_reader.threading, "Timer", return_value=timer),
        ):
            result = blob_reader.read_index_blob(context, entry)
        self.assertEqual(result.content, b"ok")
        timer.cancel.assert_called_once_with()
        process.kill.assert_called_once_with()
        process.wait.assert_called()
        process.stdout.close.assert_called_once_with()

    def test_missing_event_constructor_fails_closed_without_spawning_git(self):
        # A damaged threading adapter can raise AttributeError before Popen.
        # Never expose its private details or start a child without a watchdog.
        entry = SimpleNamespace(object_id="a" * 40)
        context = SimpleNamespace(git_root=Path(tempfile.gettempdir()))
        with (
            patch.object(blob_reader, "IndexBlob", SimpleNamespace),
            patch.object(blob_reader.threading, "Event",
                         side_effect=AttributeError("PRIVATE_EVENT_CONSTRUCTOR")),
            patch.object(blob_reader.subprocess, "Popen") as popen,
        ):
            with self.assertRaises(CodeGuardError) as raised:
                blob_reader.read_index_blob(context, entry)
        self.assertEqual(str(raised.exception), "Unable to read local Git-index blob.")
        self.assertIsNone(raised.exception.__cause__)
        self.assertTrue(raised.exception.__suppress_context__)
        popen.assert_not_called()

    def test_posix_timer_failure_kills_isolated_child_group_before_reap(self):
        # A Git descendant may retain stdout after its parent exits.
        # A failed watchdog must signal the entire isolated group.
        import signal

        process = Mock()
        process.pid = 43210
        timer = Mock()
        timer.start.side_effect = RuntimeError("PRIVATE_TIMER_START")
        entry = SimpleNamespace(object_id="a" * 40)
        context = SimpleNamespace(git_root=Path(tempfile.gettempdir()))
        sigkill = getattr(signal, "SIGKILL", 9)
        with (
            patch.object(blob_reader, "IndexBlob", SimpleNamespace),
            patch.object(blob_reader.os, "name", "posix"),
            patch.object(blob_reader.os, "killpg", create=True) as killpg,
            patch.object(blob_reader.signal, "SIGKILL", sigkill, create=True),
            patch.object(blob_reader.subprocess, "Popen", return_value=process) as popen,
            patch.object(blob_reader.threading, "Timer", return_value=timer),
        ):
            with self.assertRaises(CodeGuardError) as raised:
                blob_reader.read_index_blob(context, entry)
        self.assertEqual(str(raised.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_TIMER_START", str(raised.exception))
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        killpg.assert_called_once_with(43210, sigkill)
        process.wait.assert_called_once()
        process.stdout.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
