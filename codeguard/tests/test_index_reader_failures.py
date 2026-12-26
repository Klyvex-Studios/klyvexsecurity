"""Regression coverage for the hardened, deadline-bounded Git index reader."""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
from functools import wraps

from codeguard.core import CodeGuardError, ScanContext
from codeguard.scanners.index_blobs import _read_index_output, regular_index_blobs


def synthetic_posix(test):
    """Exercise the POSIX branch with a fake child, even on Windows."""
    @wraps(test)
    def run(self):
        api = SimpleNamespace(name="posix", P_PID=1, WEXITED=4, WNOHANG=1,
                              WNOWAIT=8, CLD_EXITED=1, waitid=None, killpg=None)
        with patch("codeguard.scanners.index_blobs.os", api), \
             patch("codeguard.scanners.index_blobs.signal", SimpleNamespace(SIGKILL=9)):
            return test(self)
    return run


class IndexReaderFailureTests(unittest.TestCase):
    def test_short_reads_continue_to_eof_without_truncating_inventory(self):
        from unittest.mock import Mock
        from codeguard.scanners import index_blobs

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        process = Mock()
        process.returncode = 0
        process.stdout.read.side_effect = [b"first", b"second", b""]
        with patch.object(index_blobs.os, "name", "nt"), \
             patch.object(index_blobs.subprocess, "Popen", return_value=process), \
             patch.object(index_blobs.threading, "Thread", InlineThread):
            self.assertEqual(_read_index_output("."), b"firstsecond")
        self.assertEqual(process.stdout.read.call_count, 3)
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_short_reads_cannot_bypass_total_byte_limit(self):
        from unittest.mock import Mock
        from codeguard.scanners import index_blobs

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        process = Mock()
        process.returncode = 0
        process.stdout.read.side_effect = [b"abc", b"def"]
        with patch.object(index_blobs.os, "name", "nt"), \
             patch.object(index_blobs, "MAX_INDEX_OUTPUT_BYTES", 5), \
             patch.object(index_blobs.subprocess, "Popen", return_value=process), \
             patch.object(index_blobs.threading, "Thread", InlineThread):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Git-index inventory exceeds the supported output limit.")
        process.wait.assert_called()
        process.stdout.close.assert_called_once()


    def test_malformed_staged_path_fails_closed_before_git_spawn(self):
        from unittest.mock import Mock
        from codeguard.scanners import index_blobs

        for invalid_path in ("bad\ud800path", None, 42, "secret\x00.txt", "\x00"):
            with self.subTest(path=repr(invalid_path)):
                context = Mock()
                context.git_root = Path(".")
                context.staged_paths = (invalid_path,)
                with patch.object(index_blobs, "_read_index_output") as read:
                    with self.assertRaises(CodeGuardError) as caught:
                        regular_index_blobs(context, staged_only=True)
                self.assertEqual(str(caught.exception),
                                 "Invalid local staged Git-index path.")
                self.assertIsNone(caught.exception.__cause__)
                read.assert_not_called()

    def test_nonposix_noninteger_returncode_cannot_authorize_success(self):
        # bool and float compare equal to zero, but neither is a valid
        # subprocess exit status. Exercise the non-POSIX wait path directly.
        from unittest.mock import Mock
        from codeguard.scanners import index_blobs

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        for invalid in (False, 0.0):
            with self.subTest(returncode=repr(invalid)):
                process = Mock()
                process.stdout.read.return_value = b""
                process.returncode = invalid
                with patch.object(index_blobs.os, "name", "nt"), \
                     patch.object(index_blobs.subprocess, "Popen",
                                  return_value=process), \
                     patch.object(index_blobs.threading, "Thread", InlineThread):
                    with self.assertRaises(CodeGuardError) as caught:
                        _read_index_output(".")
                self.assertEqual(str(caught.exception),
                                 "Unable to enumerate local Git-index objects.")
                process.wait.assert_called()
                process.stdout.close.assert_called_once()

    @unittest.skipUnless(os.name == "posix", "requires POSIX waitid")
    def test_waitid_adapter_argument_failure_fails_closed_and_reaps(self):
        from unittest.mock import Mock
        from codeguard.scanners import index_blobs

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        for error in (ValueError("PRIVATE_WAITID_VALUE"),
                      TypeError("PRIVATE_WAITID_TYPE"),
                      RuntimeError("PRIVATE_WAITID_STATE"),
                      subprocess.SubprocessError("PRIVATE_WAITID_SUBPROCESS")):
            with self.subTest(error=type(error).__name__):
                process = Mock()
                process.pid = 12345
                process.returncode = None
                process.stdout.read.return_value = b""
                with patch.object(index_blobs.threading, "Thread", InlineThread), \
                     patch.object(index_blobs.subprocess, "Popen", return_value=process), \
                     patch.object(index_blobs.os, "waitid", side_effect=error), \
                     patch.object(index_blobs.os, "killpg") as kill_group:
                    with self.assertRaises(CodeGuardError) as caught:
                        _read_index_output(".")
                self.assertEqual(str(caught.exception),
                                 "Unable to enumerate local Git-index objects.")
                self.assertIsNone(caught.exception.__cause__)
                self.assertTrue(caught.exception.__suppress_context__)
                kill_group.assert_called()
                process.wait.assert_called()
                process.stdout.close.assert_called_once()

    @unittest.skipUnless(os.name == "posix", "requires POSIX waitid")
    def test_waitid_noninteger_success_fields_fail_closed(self):
        # Python equality considers False == 0 and True == 1. A malformed
        # OS adapter must not turn those values into trusted exit evidence.
        from types import SimpleNamespace
        from unittest.mock import Mock
        from codeguard.scanners import index_blobs

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        for fields in (
            dict(si_pid=12345, si_code=os.CLD_EXITED, si_status=False),
            dict(si_pid=12345, si_code=os.CLD_EXITED, si_status=0.0),
            dict(si_pid=12345.0, si_code=os.CLD_EXITED, si_status=0),
            dict(si_pid=12345, si_code=float(os.CLD_EXITED), si_status=0),
        ):
            with self.subTest(fields=fields):
                process = Mock()
                process.pid = 12345
                process.returncode = None
                process.stdout.read.return_value = b""
                with patch.object(index_blobs.threading, "Thread", InlineThread), \
                     patch.object(index_blobs.subprocess, "Popen", return_value=process), \
                     patch.object(index_blobs.os, "waitid",
                                  return_value=SimpleNamespace(**fields)), \
                     patch.object(index_blobs.os, "killpg"):
                    with self.assertRaises(CodeGuardError) as caught:
                        _read_index_output(".")
                self.assertEqual(str(caught.exception),
                                 "Unable to enumerate local Git-index objects.")
                process.wait.assert_called()
                process.stdout.close.assert_called_once()

    @unittest.skipUnless(os.name == "posix", "requires POSIX waitid")
    def test_waitid_wrong_pid_never_authorizes_success(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from codeguard.scanners import index_blobs

        process = Mock()
        process.pid = 12345
        process.returncode = None
        process.stdout.read.return_value = b""
        result = SimpleNamespace(si_pid=54321, si_code=os.CLD_EXITED, si_status=0)

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        with patch.object(index_blobs.threading, "Thread", InlineThread), \
             patch.object(index_blobs.subprocess, "Popen", return_value=process), \
             patch.object(index_blobs.os, "waitid", return_value=result, create=True), \
             patch.object(index_blobs.os, "killpg"):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        process.wait.assert_called()
        process.stdout.close.assert_called_once()


    def test_thread_constructor_failure_reaps_spawned_git_child(self):
        # Thread construction happens after Popen. If it fails, cleanup must
        # still terminate and reap Git and close the unowned stdout pipe.
        from unittest.mock import Mock

        for failure in (RuntimeError("PRIVATE_THREAD_CONSTRUCTOR"),
                        subprocess.SubprocessError("PRIVATE_THREAD_CONSTRUCTOR")):
            with self.subTest(failure=type(failure).__name__):
                process = Mock()
                process.pid = 12345
                with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                           return_value=process), \
                     patch("codeguard.scanners.index_blobs.threading.Thread",
                           side_effect=failure), \
                     patch("codeguard.scanners.index_blobs.os.killpg", create=True):
                    with self.assertRaises(CodeGuardError) as caught:
                        _read_index_output(".")
                self.assertEqual(
                    str(caught.exception),
                    "Unable to enumerate local Git-index objects.",
                )
                self.assertIsNone(caught.exception.__cause__)
                self.assertTrue(caught.exception.__suppress_context__)
                process.wait.assert_called()
                process.stdout.close.assert_called_once()

    def test_thread_start_attribute_error_is_sanitized_and_reaped(self):
        # A malformed Thread.start accessor must not escape the scanner's
        # error boundary or prevent cleanup of an already launched Git child.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread.start",
                   side_effect=AttributeError("PRIVATE_THREAD_START")), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_nonposix_wait_attribute_error_is_sanitized_and_reaped(self):
        # Synthetic Windows process handles can expose a broken wait method.
        # The failure must remain sanitized and cleanup must still run.
        from unittest.mock import Mock

        process = Mock()
        process.stdout.read.return_value = b""
        process.returncode = 0
        process.wait.side_effect = AttributeError("PRIVATE_WAIT_ADAPTER")

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        with patch("codeguard.scanners.index_blobs.os.name", "nt"), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread",
                   InlineThread):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("PRIVATE_WAIT_ADAPTER", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_completion_wait_attribute_error_is_sanitized_and_reaped(self):
        # A damaged Event.wait() must not leak implementation details or
        # bypass cleanup of the already spawned Git subprocess.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        event = Mock()
        event.wait.side_effect = AttributeError("PRIVATE_WAIT_ADAPTER")
        # Do not let the injected completion Event alter real Thread startup.
        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        with patch("codeguard.scanners.index_blobs.threading.Thread", InlineThread), \
             patch("codeguard.scanners.index_blobs.threading.Event",
                   return_value=event), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("PRIVATE_WAIT_ADAPTER", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        process.wait.assert_called()

    def test_stdout_read_attribute_error_is_sanitized_and_reaped(self):
        # A broken stream adapter may expose read as a failing property.
        # The worker must capture the failure, not emit an uncaught traceback.
        from unittest.mock import Mock, PropertyMock

        process = Mock()
        process.pid = 12345
        type(process.stdout).read = PropertyMock(
            side_effect=AttributeError("PRIVATE_READ_PROPERTY")
        )
        try:
            with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                       return_value=process), \
                 patch("codeguard.scanners.index_blobs.os.killpg", create=True):
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(".")
            self.assertEqual(str(caught.exception),
                             "Unable to enumerate local Git-index objects.")
            self.assertNotIn("PRIVATE_READ_PROPERTY", str(caught.exception))
            process.wait.assert_called()
            process.stdout.close.assert_called_once()
        finally:
            del type(process.stdout).read

    def test_spurious_completion_signal_cannot_authorize_unread_output(self):
        # A broken synchronization primitive can claim completion before
        # the reader has run. Never return bytes that the reader did not finish.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        process.returncode = 0
        event = Mock()
        event.wait.return_value = True
        event.is_set.return_value = True

        class NeverRunThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                pass

        with patch("codeguard.scanners.index_blobs.threading.Event",
                   return_value=event), \
             patch("codeguard.scanners.index_blobs.threading.Thread",
                   NeverRunThread), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        process.wait.assert_called()
        # A spurious Event.is_set() must not close a pipe owned by a reader
        # whose completion has not been established.
        process.stdout.close.assert_not_called()

    def test_non_posix_pid_accessor_failure_preserves_start_error(self):
        # A damaged Popen.pid property must not mask the original thread
        # startup failure or prevent direct-child termination and reaping.
        from unittest.mock import Mock, PropertyMock

        process = Mock()
        process.poll.return_value = None  # The child is still running.
        type(process).pid = PropertyMock(
            side_effect=OSError("PRIVATE_PID_DETAIL")
        )
        try:
            with patch("codeguard.scanners.index_blobs.os.name", "nt"), \
                 patch("codeguard.scanners.index_blobs.subprocess.Popen",
                       return_value=process), \
                 patch("codeguard.scanners.index_blobs.threading.Thread.start",
                       side_effect=RuntimeError("PRIVATE_START_DETAIL")):
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(".")
            self.assertEqual(str(caught.exception),
                             "Unable to enumerate local Git-index objects.")
            self.assertIsNone(caught.exception.__cause__)
            self.assertTrue(caught.exception.__suppress_context__)
            process.kill.assert_called()
            process.wait.assert_called()
            process.stdout.close.assert_called_once()
        finally:
            del type(process).pid

    def test_non_posix_poll_subprocess_error_preserves_start_failure(self):
        # On non-POSIX hosts, a broken poll() must not replace the original
        # sanitized thread-start failure or prevent direct-child cleanup.
        from unittest.mock import Mock

        process = Mock()
        process.poll.side_effect = subprocess.SubprocessError("PRIVATE_POLL_DETAIL")
        with patch("codeguard.scanners.index_blobs.os.name", "nt"), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread.start",
                   side_effect=RuntimeError("PRIVATE_START_DETAIL")):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        process.kill.assert_called_once()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_subprocess_kill_failure_does_not_mask_original_error(self):
        from unittest.mock import Mock

        process = Mock()
        process.poll.return_value = None
        process.pid = 12345
        process.kill.side_effect = subprocess.SubprocessError("PRIVATE_KILL_DETAIL")
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread.start",
                   side_effect=RuntimeError("PRIVATE_START_DETAIL")), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        process.kill.assert_called()
        process.wait.assert_called()

    def test_event_subprocess_error_is_sanitized_before_spawn(self):
        # A damaged synchronization adapter may raise a subprocess-specific
        # exception even before the Git subprocess is launched.
        from unittest.mock import Mock

        launcher = Mock()
        with patch("codeguard.scanners.index_blobs.threading.Event",
                   side_effect=subprocess.SubprocessError("PRIVATE_EVENT_STATE")), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen", launcher):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        launcher.assert_not_called()
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_missing_event_constructor_is_sanitized_before_spawn(self):
        # A damaged synchronization adapter may raise AttributeError while
        # constructing the event. Git must never be launched in that case.
        from unittest.mock import Mock

        launcher = Mock()
        with patch("codeguard.scanners.index_blobs.threading.Event",
                   side_effect=AttributeError("PRIVATE_EVENT_CONSTRUCTOR")), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen", launcher):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        launcher.assert_not_called()
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_event_initialization_failure_never_launches_git(self):
        # Failure before the reader's cleanup scope must not leave a child
        # running. Construct synchronization state before Popen.
        from unittest.mock import Mock

        launcher = Mock()
        with patch("codeguard.scanners.index_blobs.threading.Event",
                   side_effect=RuntimeError("SYNTHETIC_EVENT_SECRET")), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen", launcher):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        launcher.assert_not_called()
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_event_set_attribute_error_is_contained(self):
        # A broken completion signal must not emit a worker traceback or
        # authorize an index result, even when the reader finishes inline.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        process.stdout.read.return_value = b""
        event = Mock()
        event.set.side_effect = AttributeError("PRIVATE_EVENT_SET")
        event.wait.return_value = False

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        with patch("codeguard.scanners.index_blobs.threading.Event",
                   return_value=event), \
             patch("codeguard.scanners.index_blobs.threading.Thread",
                   InlineThread), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("PRIVATE_EVENT_SET", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_reader_event_signal_failure_is_contained(self):
        # Run the reader synchronously to deterministically exercise the
        # worker's finally block without racing a real background thread.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        process.stdout.read.return_value = b""
        event = Mock()
        event.set.side_effect = RuntimeError("PRIVATE_EVENT_SIGNAL")
        event.wait.return_value = False
        event.is_set.return_value = False

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        with patch("codeguard.scanners.index_blobs.threading.Event",
                   return_value=event), \
             patch("codeguard.scanners.index_blobs.threading.Thread",
                   InlineThread), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("PRIVATE_EVENT_SIGNAL", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        event.set.assert_called_once()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_broken_returncode_accessor_fails_closed_and_reaps(self):
        from unittest.mock import Mock, PropertyMock

        process = Mock()
        process.pid = 12345
        process.stdout.read.return_value = b""
        type(process).returncode = PropertyMock(
            side_effect=RuntimeError("PRIVATE_RETURNCODE_MARKER")
        )
        try:
            with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                       return_value=process), \
                 patch("codeguard.scanners.index_blobs.os.killpg", create=True):
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(".")
            self.assertEqual(str(caught.exception),
                             "Unable to enumerate local Git-index objects.")
            self.assertNotIn("PRIVATE_RETURNCODE_MARKER", str(caught.exception))
            self.assertIsNone(caught.exception.__cause__)
            process.wait.assert_called()
            process.stdout.close.assert_called_once()
        finally:
            del type(process).returncode

    def test_cleanup_stdout_attribute_error_does_not_mask_start_failure(self):
        # Accessing stdout during finally may itself raise AttributeError.
        # Preserve the sanitized startup error and still reap the child.
        from unittest.mock import Mock, PropertyMock

        process = Mock()
        process.pid = 12345
        type(process).stdout = PropertyMock(
            side_effect=AttributeError("PRIVATE_STDOUT_ACCESSOR")
        )
        try:
            with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                       return_value=process), \
                 patch("codeguard.scanners.index_blobs.threading.Thread.start",
                       side_effect=RuntimeError("PRIVATE_START_FAILURE")), \
                 patch("codeguard.scanners.index_blobs.os.killpg", create=True):
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(".")
            self.assertEqual(str(caught.exception),
                             "Unable to enumerate local Git-index objects.")
            self.assertIsNone(caught.exception.__cause__)
            self.assertTrue(caught.exception.__suppress_context__)
            process.wait.assert_called()
        finally:
            del type(process).stdout

    def test_cleanup_wait_attribute_error_preserves_start_failure(self):
        # A malformed Popen.wait() must not replace the original sanitized
        # startup failure or prevent best-effort stdout descriptor closure.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        process.wait.side_effect = AttributeError("PRIVATE_WAIT_ACCESSOR")
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread.start",
                   side_effect=RuntimeError("PRIVATE_START_FAILURE")), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        process.wait.assert_called_once()
        process.stdout.close.assert_called_once()

    def test_unavailable_git_is_sanitized(self):
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   side_effect=OSError("SYNTHETIC_PRIVATE_MARKER")):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_subprocess_launcher_error_is_sanitized(self):
        # Popen may raise a SubprocessError rather than OSError. Never leak
        # launcher details or allow an unhandled traceback from the scanner.
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   side_effect=subprocess.SubprocessError("SYNTHETIC_LAUNCH_SECRET")):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("SYNTHETIC_LAUNCH_SECRET", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_thread_start_subprocess_error_is_sanitized_and_child_reaped(self):
        # A subprocess API may raise SubprocessError after Popen; do not
        # leak private diagnostics or skip cleanup.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread.start",
                   side_effect=subprocess.SubprocessError("PRIVATE_SUBPROCESS_MARKER")), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("PRIVATE_SUBPROCESS_MARKER", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_subprocess_stream_failure_is_sanitized_and_reaped(self):
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        process.stdout.read.side_effect = subprocess.SubprocessError(
            "SYNTHETIC_STREAM_SECRET"
        )
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("SYNTHETIC_STREAM_SECRET", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        process.wait.assert_called()

    def test_thread_start_argument_errors_are_sanitized_and_child_cleaned(self):
        from unittest.mock import Mock

        for failure in (ValueError("SYNTHETIC_PRIVATE_MARKER"),
                        TypeError("SYNTHETIC_PRIVATE_MARKER")):
            with self.subTest(failure=type(failure).__name__):
                process = Mock()
                process.pid = 12345
                process.poll.return_value = None
                process.stdout = Mock()
                with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                           return_value=process), \
                     patch("codeguard.scanners.index_blobs.threading.Thread.start",
                           side_effect=failure), \
                     patch("codeguard.scanners.index_blobs.os.killpg", create=True):
                    with self.assertRaises(CodeGuardError) as caught:
                        _read_index_output(".")
                self.assertEqual(str(caught.exception),
                                 "Unable to enumerate local Git-index objects.")
                self.assertNotIn("SYNTHETIC_PRIVATE_MARKER", str(caught.exception))
                self.assertIsNone(caught.exception.__cause__)
                self.assertTrue(caught.exception.__suppress_context__)
                process.kill.assert_called()
                process.wait.assert_called()
                process.stdout.close.assert_called_once()

    def test_pid_inspection_failure_does_not_mask_thread_start_error(self):
        from unittest.mock import Mock, PropertyMock

        process = Mock()
        process.poll.return_value = None
        type(process).pid = PropertyMock(side_effect=OSError("SYNTHETIC_PID_SECRET"))
        try:
            with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                       return_value=process), \
                 patch("codeguard.scanners.index_blobs.threading.Thread.start",
                       side_effect=RuntimeError("SYNTHETIC_START_SECRET")), \
                 patch("codeguard.scanners.index_blobs.os.killpg", create=True) as kill_group:
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(".")
            self.assertEqual(str(caught.exception),
                             "Unable to enumerate local Git-index objects.")
            self.assertIsNone(caught.exception.__cause__)
            self.assertTrue(caught.exception.__suppress_context__)
            kill_group.assert_not_called()
            process.kill.assert_called()
            process.wait.assert_called()
            process.stdout.close.assert_called_once()
        finally:
            del type(process).pid

    def test_boolean_pid_never_targets_process_group(self):
        # bool subclasses int; killpg(True, ...) could signal PGID 1.
        from unittest.mock import Mock

        process = Mock()
        process.poll.return_value = None
        process.pid = True
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread.start",
                   side_effect=RuntimeError("SYNTHETIC_START_SECRET")), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True) as kill_group:
            with self.assertRaises(CodeGuardError):
                _read_index_output(".")
        kill_group.assert_not_called()
        process.kill.assert_called()
        process.wait.assert_called()

    @synthetic_posix
    def test_invalid_pid_never_reaches_posix_waitid(self):
        # A corrupt Popen handle must not allow waitid(P_PID, True) to
        # inspect PID 1; the cleanup path already rejects boolean PGIDs.
        from unittest.mock import Mock

        process = Mock()
        process.pid = True
        process.returncode = None
        process.stdout.read.return_value = b""
        event = Mock()
        event.wait.return_value = True

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        with patch("codeguard.scanners.index_blobs.os.name", "posix"), \
             patch("codeguard.scanners.index_blobs.threading.Event",
                   return_value=event), \
             patch("codeguard.scanners.index_blobs.threading.Thread",
                   InlineThread), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.os.waitid") as waitid, \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True) as kill_group:
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        waitid.assert_not_called()
        kill_group.assert_not_called()
        process.wait.assert_called()

    @synthetic_posix
    def test_incomplete_waitid_result_fails_closed_and_reaps(self):
        # A partial OS waitid result must not leak AttributeError or
        # accidentally authorize a successful inventory.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        process.returncode = None
        process.stdout.read.return_value = b""
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.os.waitid",
                   return_value=object()), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        process.wait.assert_called()

    @synthetic_posix
    def test_waitid_child_disappears_fails_closed_and_reaps(self):
        # A competing reaper or damaged waitid adapter may report ECHILD.
        # Never interpret that as a successful Git exit or expose OS details.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        process.returncode = None
        process.stdout.read.return_value = b""
        with patch("codeguard.scanners.index_blobs.os.name", "posix"), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.os.waitid",
                   side_effect=ChildProcessError("PRIVATE_CHILD_STATUS")), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True) as kill_group:
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("PRIVATE_CHILD_STATUS", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        kill_group.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    @synthetic_posix
    def test_signaled_waitid_result_never_authorizes_success(self):
        # A signal termination with a zero synthetic status is not a clean
        # Git exit. Verify both fields, not si_status alone.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        process.returncode = None
        process.stdout.read.return_value = b""
        status = Mock(si_code=1, si_status=0)
        with patch("codeguard.scanners.index_blobs.os.name", "posix"), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.os.waitid",
                   return_value=status), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            # Use the actual platform constant rather than assuming numeric
            # CLD_EXITED values are portable.
            with patch("codeguard.scanners.index_blobs.os.CLD_EXITED", 99):
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_stdout_accessor_failure_does_not_mask_start_error(self):
        from unittest.mock import Mock, PropertyMock

        process = Mock()
        process.pid = 12345
        type(process).stdout = PropertyMock(
            side_effect=OSError("SYNTHETIC_STDOUT_SECRET")
        )
        try:
            with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                       return_value=process), \
                 patch("codeguard.scanners.index_blobs.threading.Thread.start",
                       side_effect=RuntimeError("SYNTHETIC_START_SECRET")), \
                 patch("codeguard.scanners.index_blobs.os.killpg", create=True):
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(".")
            self.assertEqual(str(caught.exception),
                             "Unable to enumerate local Git-index objects.")
            self.assertIsNone(caught.exception.__cause__)
            self.assertTrue(caught.exception.__suppress_context__)
            process.wait.assert_called()
        finally:
            del type(process).stdout

    def test_event_status_failure_does_not_mask_start_error(self):
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        event = Mock()
        event.is_set.side_effect = RuntimeError("SYNTHETIC_EVENT_STATUS_SECRET")
        class FailedThread:
            def __init__(self, *, target, daemon):
                pass

            def is_alive(self):
                return False

            def start(self):
                raise RuntimeError("SYNTHETIC_START_SECRET")

        with patch("codeguard.scanners.index_blobs.threading.Thread", FailedThread), \
             patch("codeguard.scanners.index_blobs.threading.Event",
                   return_value=event), \
             patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_pipe_close_failure_does_not_mask_thread_start_error(self):
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        process.stdout.close.side_effect = OSError("SYNTHETIC_CLOSE_SECRET")
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread.start",
                   side_effect=RuntimeError("SYNTHETIC_START_SECRET")), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_reap_subprocess_error_does_not_mask_sanitized_start_failure(self):
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        process.wait.side_effect = subprocess.SubprocessError("SYNTHETIC_REAP_SECRET")
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread.start",
                   side_effect=RuntimeError("SYNTHETIC_START_SECRET")), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_monotonic_clock_failure_reaps_child_and_sanitizes_error(self):
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.time.monotonic",
                   side_effect=RuntimeError("SYNTHETIC_CLOCK_SECRET")), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("SYNTHETIC_CLOCK_SECRET", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_missing_terminal_nul_fails_closed(self):
        context = ScanContext(root=Path("."), git_root=Path("."))
        with patch("codeguard.scanners.index_blobs._read_index_output",
                   return_value=b"100644 " + b"a" * 40 + b" 0\tsensitive.txt"):
            with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                regular_index_blobs(context)

    def test_empty_middle_record_fails_closed(self):
        context = ScanContext(root=Path("."), git_root=Path("."))
        record = b"100644 " + b"a" * 40 + b" 0\tsafe.txt\0"
        with patch("codeguard.scanners.index_blobs._read_index_output",
                   return_value=record + b"\0"):
            with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                regular_index_blobs(context)

    def test_empty_path_fails_closed_even_for_skipped_stage(self):
        context = ScanContext(root=Path("."), git_root=Path("."))
        # An empty pathname is not a valid Git index entry. Do not silently
        # discard malformed records just because their stage is non-zero.
        for stage in (b"0", b"1"):
            with self.subTest(stage=stage):
                malformed = b"100644 " + b"a" * 40 + b" " + stage + b"\t\0"
                with patch("codeguard.scanners.index_blobs._read_index_output",
                           return_value=malformed):
                    with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                        regular_index_blobs(context)

    def test_malformed_stage_is_not_silently_skipped(self):
        context = ScanContext(root=Path("."), git_root=Path("."))
        oid = b"a" * 40
        for stage in (b"", b"4", b"00", b"X", b"1 "):
            with self.subTest(stage=stage):
                record = b"100644 " + oid + b" " + stage + b"\tsecret.txt\0"
                with patch("codeguard.scanners.index_blobs._read_index_output",
                           return_value=record):
                    with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                        regular_index_blobs(context)

    def test_duplicate_conflict_stage_for_same_path_fails_closed(self):
        # A real Git index can hold distinct stages 1/2/3 for a path,
        # but duplicate stage/path records are ambiguous and must fail.
        context = ScanContext(root=Path("."), git_root=Path("."))
        oid_a = b"a" * 40
        oid_b = b"b" * 40
        for stage in (b"1", b"2", b"3"):
            with self.subTest(stage=stage):
                first = b"100644 " + oid_a + b" " + stage + b"\tconflict.txt\0"
                second = b"100644 " + oid_b + b" " + stage + b"\tconflict.txt\0"
                with patch("codeguard.scanners.index_blobs._read_index_output",
                           return_value=first + second):
                    with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                        regular_index_blobs(context)

    def test_valid_conflict_stages_are_still_skipped(self):
        context = ScanContext(root=Path("."), git_root=Path("."))
        oid = b"a" * 40
        for stage in (b"1", b"2", b"3"):
            with self.subTest(stage=stage):
                record = b"100644 " + oid + b" " + stage + b"\tconflict.txt\0"
                with patch("codeguard.scanners.index_blobs._read_index_output",
                           return_value=record):
                    self.assertEqual(regular_index_blobs(context), ())

    def test_invalid_git_index_modes_fail_closed(self):
        context = ScanContext(root=Path("."), git_root=Path("."))
        oid = b"a" * 40
        # A malformed mode must never be silently ignored, even if the
        # conflict stage is nonzero or the path is not staged.
        for mode in (b"100600", b"100664", b"100644x", b"000000", b"40000"):
            for stage in (b"0", b"1"):
                with self.subTest(mode=mode, stage=stage):
                    record = mode + b" " + oid + b" " + stage + b"\tsecret.txt\0"
                    with patch("codeguard.scanners.index_blobs._read_index_output",
                               return_value=record):
                        with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                            regular_index_blobs(context)

    def test_valid_symlink_and_gitlink_modes_are_excluded(self):
        context = ScanContext(root=Path("."), git_root=Path("."))
        oid = b"a" * 40
        for mode in (b"120000", b"160000"):
            with self.subTest(mode=mode):
                record = mode + b" " + oid + b" 0\tignored.txt\0"
                with patch("codeguard.scanners.index_blobs._read_index_output",
                           return_value=record):
                    self.assertEqual(regular_index_blobs(context), ())

    def test_real_git_index_and_exact_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "-C", str(root), "init", "-q"],
                           check=True, stdout=subprocess.DEVNULL)
            (root / "sample.txt").write_bytes(b"safe\n")
            subprocess.run(["git", "-C", str(root), "add", "sample.txt"],
                           check=True, stdout=subprocess.DEVNULL)
            output = _read_index_output(root)
            self.assertTrue(output.endswith(b"\0"))
            with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES",
                       len(output)):
                self.assertEqual(_read_index_output(root), output)
            with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES",
                       len(output) - 1):
                with self.assertRaisesRegex(CodeGuardError, "supported output limit"):
                    _read_index_output(root)
            context = ScanContext(root=root, git_root=root)
            self.assertEqual([item.path for item in regular_index_blobs(context)],
                             [b"sample.txt"])


    @synthetic_posix
    def test_waitid_broken_status_property_fails_closed(self):
        # A malformed waitid adapter must not leak an attribute-access error
        # or treat a partially available status as a successful child exit.
        from unittest.mock import Mock

        class BrokenStatus:
            si_code = 1

            @property
            def si_status(self):
                raise AttributeError("PRIVATE_WAITID_STATUS")

        process = Mock()
        process.pid = 12345
        process.returncode = None
        process.stdout.read.return_value = b""

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread",
                   InlineThread), \
             patch("codeguard.scanners.index_blobs.os.waitid",
                   return_value=BrokenStatus()), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertNotIn("PRIVATE_WAITID_STATUS", str(caught.exception))
        process.wait.assert_called()
        process.stdout.close.assert_called_once()



    def test_missing_pid_attribute_does_not_mask_start_failure(self):
        # A synthetic Popen without a pid attribute must not turn a
        # sanitized startup failure into an AttributeError during cleanup.
        from unittest.mock import Mock, PropertyMock

        process = Mock()
        type(process).pid = PropertyMock(
            side_effect=AttributeError("PRIVATE_MISSING_PID")
        )
        try:
            with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                       return_value=process), \
                 patch("codeguard.scanners.index_blobs.threading.Thread.start",
                       side_effect=RuntimeError("PRIVATE_THREAD_START")), \
                 patch("codeguard.scanners.index_blobs.os.killpg", create=True) as kill_group:
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(".")
            self.assertEqual(str(caught.exception),
                             "Unable to enumerate local Git-index objects.")
            self.assertIsNone(caught.exception.__cause__)
            self.assertTrue(caught.exception.__suppress_context__)
            kill_group.assert_not_called()
            process.wait.assert_called()
            process.stdout.close.assert_called_once()
        finally:
            del type(process).pid

    def test_stdout_close_attribute_error_preserves_start_failure(self):
        # A malformed close descriptor must not mask a sanitized failure
        # after the child has already been terminated and reaped.
        from unittest.mock import Mock, PropertyMock

        process = Mock()
        process.pid = 12345
        type(process.stdout).close = PropertyMock(
            side_effect=AttributeError("PRIVATE_CLOSE_DESCRIPTOR")
        )
        try:
            with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                       return_value=process), \
                 patch("codeguard.scanners.index_blobs.threading.Thread.start",
                       side_effect=RuntimeError("PRIVATE_THREAD_START")), \
                 patch("codeguard.scanners.index_blobs.os.killpg", create=True):
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(".")
            self.assertEqual(str(caught.exception),
                             "Unable to enumerate local Git-index objects.")
            self.assertIsNone(caught.exception.__cause__)
            self.assertTrue(caught.exception.__suppress_context__)
            process.wait.assert_called()
        finally:
            del type(process.stdout).close

    def test_partially_started_reader_keeps_pipe_open(self):
        # Thread.start may schedule the worker before raising. Do not close
        # stdout while that worker could still be reading from the pipe.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        worker = Mock()
        worker.start.side_effect = RuntimeError("PRIVATE_PARTIAL_START")
        worker.is_alive.return_value = True
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread",
                   return_value=worker), \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        self.assertIsNone(caught.exception.__cause__)
        process.wait.assert_called()
        process.stdout.close.assert_not_called()

    def test_duplicate_stage_zero_path_fails_closed(self):
        # A corrupt inventory with two stage-zero entries for the same
        # pathname must not allow ambiguous object IDs into the scan.
        context = ScanContext(root=Path("."), git_root=Path("."))
        first = b"100644 " + b"a" * 40 + b" 0\tsecret.txt\0"
        second = b"100755 " + b"b" * 40 + b" 0\tsecret.txt\0"
        with patch("codeguard.scanners.index_blobs._read_index_output",
                   return_value=first + second):
            with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                regular_index_blobs(context)

    def test_same_path_in_conflict_stages_is_not_duplicate_stage_zero(self):
        # Git legitimately represents conflicts with multiple nonzero stages.
        context = ScanContext(root=Path("."), git_root=Path("."))
        oid = b"a" * 40
        output = (b"100644 " + oid + b" 1\tconflict.txt\0"
                  + b"100644 " + oid + b" 2\tconflict.txt\0"
                  + b"100644 " + oid + b" 3\tconflict.txt\0")
        with patch("codeguard.scanners.index_blobs._read_index_output",
                   return_value=output):
            self.assertEqual(regular_index_blobs(context), ())

    def test_mixed_resolved_and_conflict_stages_fail_closed(self):
        # A stage-zero entry cannot coexist with unresolved conflict stages.
        # Exercise both record orders to catch order-dependent acceptance.
        context = ScanContext(root=Path("."), git_root=Path("."))
        oid = b"a" * 40
        resolved = b"100644 " + oid + b" 0\tsecret.txt\0"
        conflict = b"100644 " + oid + b" 2\tsecret.txt\0"
        for output in (resolved + conflict, conflict + resolved):
            with self.subTest(output=output), patch(
                "codeguard.scanners.index_blobs._read_index_output",
                return_value=output,
            ):
                with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                    regular_index_blobs(context)

    def test_record_limit_boundary_accepts_valid_records(self):
        # A valid inventory at the exact record limit must remain readable.
        # Rejecting at >= instead of > would break legitimate large indexes.
        from codeguard.scanners import index_blobs
        context = ScanContext(root=Path("."), git_root=Path("."))
        oid = b"a" * 40
        output = (b"100644 " + oid + b" 0\tfirst.txt\0"
                  + b"100644 " + oid + b" 0\tsecond.txt\0")
        with patch.object(index_blobs, "MAX_INDEX_RECORDS", 2), \
             patch.object(index_blobs, "_read_index_output",
                          return_value=output):
            self.assertEqual(
                [entry.path for entry in regular_index_blobs(context)],
                [b"first.txt", b"second.txt"],
            )

    def test_record_limit_counts_skipped_conflict_stages(self):
        # Non-zero conflict stages cannot bypass the inventory record cap.
        # Enforce the cap before filtering stages or materializing records.
        from codeguard.scanners import index_blobs
        context = ScanContext(root=Path("."), git_root=Path("."))
        oid = b"a" * 40
        record = b"100644 " + oid + b" 1\tconflict.txt\0"
        with patch.object(index_blobs, "MAX_INDEX_RECORDS", 2), \
             patch.object(index_blobs, "_read_index_output",
                          return_value=record * 3):
            with self.assertRaisesRegex(CodeGuardError, "supported record limit"):
                regular_index_blobs(context)

    def test_excessive_index_records_rejected_before_split(self):
        # A stream of tiny records must not allocate a list of more than
        # MAX_INDEX_RECORDS elements before enforcing the record cap.
        from codeguard.scanners import index_blobs
        context = ScanContext(root=Path("."), git_root=Path("."))
        oversized = b"x\0" * 4
        with patch.object(index_blobs, "MAX_INDEX_RECORDS", 3), \
             patch.object(index_blobs, "_read_index_output",
                          return_value=oversized):
            with self.assertRaisesRegex(CodeGuardError, "supported record limit"):
                regular_index_blobs(context)


    def test_duplicate_unresolved_stage_rejected_in_both_orders(self):
        # A valid conflict may contain stages 1/2/3, but each (path, stage)
        # pair must be unique regardless of object ID or record order.
        context = ScanContext(root=Path("."), git_root=Path("."))
        oid_a, oid_b = b"a" * 40, b"b" * 40
        first = b"100644 " + oid_a + b" 2\tconflict.txt\0"
        duplicate = b"100755 " + oid_b + b" 2\tconflict.txt\0"
        other = b"100644 " + oid_a + b" 1\tconflict.txt\0"
        for output in (first + duplicate, duplicate + first,
                       other + first + duplicate):
            with self.subTest(output=output), patch(
                "codeguard.scanners.index_blobs._read_index_output",
                return_value=output,
            ):
                with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                    regular_index_blobs(context)

    def test_staged_filter_does_not_hide_malformed_unselected_records(self):
        # A staged-only scan must validate the entire Git-index inventory,
        # including entries outside the selected paths. Otherwise a corrupt
        # unselected record could silently bypass the fail-closed boundary.
        context = ScanContext(
            root=Path("."), git_root=Path("."),
            staged_paths=frozenset({"selected.txt"}),
        )
        oid = b"a" * 40
        selected = b"100644 " + oid + b" 0\tselected.txt\0"
        unrelated = b"100644 " + oid + b" 2\tunselected.txt\0"
        duplicate = b"100755 " + oid + b" 2\tunselected.txt\0"
        for output in (selected + unrelated + duplicate,
                       unrelated + selected + duplicate):
            with self.subTest(output=output), patch(
                "codeguard.scanners.index_blobs._read_index_output",
                return_value=output,
            ):
                with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                    regular_index_blobs(context, staged_only=True)


    def test_staged_filter_rejects_mixed_stages_outside_selection(self):
        # Validation must cover the complete inventory even when the
        # malformed pathname is not among the requested staged files.
        context = ScanContext(
            root=Path("."), git_root=Path("."),
            staged_paths=frozenset({"selected.txt"}),
        )
        oid = b"a" * 40
        selected = b"100644 " + oid + b" 0\tselected.txt\0"
        resolved = b"100644 " + oid + b" 0\tunselected.txt\0"
        conflict = b"100644 " + oid + b" 2\tunselected.txt\0"
        for output in (selected + resolved + conflict,
                       conflict + selected + resolved):
            with self.subTest(output=output), patch(
                "codeguard.scanners.index_blobs._read_index_output",
                return_value=output,
            ):
                with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                    regular_index_blobs(context, staged_only=True)

    def test_nonbytes_stdout_fails_closed_and_reaps(self):
        # An unexpected stream adapter must not authorize parsing a textual
        # or mutable response as a trusted Git-index byte inventory.
        from unittest.mock import Mock

        for malformed in ("100644 deadbeef 0\\tfile\\0", bytearray(b"")):
            with self.subTest(stream_type=type(malformed).__name__):
                process = Mock()
                process.pid = 12345
                process.stdout.read.return_value = malformed
                with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                           return_value=process):
                    with patch("codeguard.scanners.index_blobs.os.killpg", create=True):
                        with self.assertRaises(CodeGuardError) as caught:
                            _read_index_output(".")
                self.assertEqual(
                    str(caught.exception),
                    "Unable to enumerate local Git-index objects.",
                )
                self.assertIsNone(caught.exception.__cause__)
                process.wait.assert_called()
                process.stdout.close.assert_called_once()

    @unittest.skipUnless(os.name == "posix", "POSIX waitid validation only")
    def test_prepopulated_posix_returncode_cannot_bypass_waitid(self):
        # A malformed subprocess adapter must not authorize output merely
        # by claiming exit code zero before waitid verifies PID and status.
        from unittest.mock import Mock

        process = Mock()
        process.pid = 12345
        process.returncode = 0
        process.stdout.read.return_value = b""

        class InlineThread:
            def __init__(self, *, target, daemon):
                self.target = target

            def start(self):
                self.target()

        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   return_value=process), \
             patch("codeguard.scanners.index_blobs.threading.Thread",
                   InlineThread), \
             patch("codeguard.scanners.index_blobs.os.waitid") as waitid, \
             patch("codeguard.scanners.index_blobs.os.killpg", create=True):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(str(caught.exception),
                         "Unable to enumerate local Git-index objects.")
        waitid.assert_not_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()


    @synthetic_posix
    def test_monotonic_clock_failure_after_spawn_is_sanitized_and_reaped(self):
        # A clock adapter can fail after Popen has created the child. The
        # scanner must preserve the sanitized public error and still perform
        # process/pipe cleanup rather than leaking the clock exception.
        from unittest.mock import Mock
        from codeguard.scanners import index_blobs

        process = Mock()
        process.pid = 12345
        process.stdout.read.return_value = b""
        with patch.object(index_blobs.subprocess, "Popen", return_value=process), \
             patch.object(index_blobs.time, "monotonic",
                          side_effect=RuntimeError("PRIVATE_CLOCK_STATE")), \
             patch.object(index_blobs.os, "killpg") as kill_group:
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertEqual(
            str(caught.exception),
            "Unable to enumerate local Git-index objects.",
        )
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        kill_group.assert_called()
        process.kill.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
