"""Synthetic tests for bounded reads of Git-index object bytes."""
from __future__ import annotations

import io
import itertools
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError, ScanContext, create_context
from codeguard.scanners.blob_reader import MAX_BLOB_BYTES, read_index_blob
from codeguard.scanners.index_blobs import IndexBlob, regular_index_blobs

DUMMY_OID = "a" * 40


def fake_process(data: bytes, *, code: int = 0, running: bool = False):
    proc = Mock()
    proc.stdout = io.BytesIO(data)
    proc.returncode = None if (running or (os.name == "posix" and type(code) is int and code == 0)) else code
    proc.pid = 12345
    proc.poll.return_value = None if running else code
    proc.wait.return_value = code
    return proc


class BlobReaderBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))
        self.entry = IndexBlob(b"synthetic.txt", DUMMY_OID)
        # POSIX uses waitid(WNOWAIT) before reaping the process-group leader.
        # Give synthetic processes a deterministic, non-reaping exit status.
        if os.name == "posix":
            status = SimpleNamespace(si_pid=12345, si_code=os.CLD_EXITED,
                                     si_status=0)
            waiter = patch("codeguard.scanners.blob_reader.os.waitid",
                           return_value=status)
            waiter.start()
            self.addCleanup(waiter.stop)
            # Synthetic PID fixtures must never signal a real process group.
            killer = patch("codeguard.scanners.blob_reader.os.killpg")
            killer.start()
            self.addCleanup(killer.stop)

    def test_noninteger_exit_status_fails_closed_and_cleans_up(self):
        # bool and float compare equal to zero in Python but are not
        # trustworthy native subprocess exit statuses.
        for invalid in (False, 0.0, "0", None):
            with self.subTest(returncode=repr(invalid)):
                proc = fake_process(b"private-fixture", code=invalid)
                # Non-POSIX wait must provide a native integer exit status.
                with patch("codeguard.scanners.blob_reader.os.name", "nt"), \
                     patch("codeguard.scanners.blob_reader.subprocess.Popen",
                           return_value=proc):
                    with self.assertRaises(CodeGuardError) as caught:
                        read_index_blob(self.context, self.entry)
                self.assertEqual(str(caught.exception),
                                 "Unable to read local Git-index blob.")
                proc.wait.assert_called()
                self.assertTrue(proc.stdout.closed)

    def test_exact_limit_and_binary_bytes(self):
        proc = fake_process(b"\x00\xffok")
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc) as popen:
            result = read_index_blob(self.context, self.entry, max_bytes=4)
        self.assertEqual(result.status, "read")
        self.assertEqual(result.content, b"\x00\xffok")
        self.assertTrue(proc.stdout.closed)
        args, kwargs = popen.call_args
        self.assertEqual(args[0][-3:], ["cat-file", "blob", DUMMY_OID])
        self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)

    def test_successful_read_uses_boolean_timeout_flag(self):
        # Regression: timed_out is a bool, not an Event. A normal Git exit
        # must not raise AttributeError from calling timed_out.is_set().
        proc = fake_process(b"safe-content", code=0)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            result = read_index_blob(self.context, self.entry)
        self.assertEqual((result.status, result.content), ("read", b"safe-content"))
        proc.wait.assert_called()
        self.assertTrue(proc.stdout.closed)

    def test_delayed_watchdog_cannot_extend_monotonic_deadline(self):
        # Timer callbacks can be delayed under scheduler load. Even if the
        # event has not fired, an expired deadline must reject blob bytes.
        for data, limit in ((b"safe", 4), (b"oversize", 2)):
            with self.subTest(data=data):
                proc = fake_process(data, code=0)
                with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
                     patch("codeguard.scanners.blob_reader.threading.Timer"), \
                     patch("codeguard.scanners.blob_reader.time.monotonic",
                           side_effect=[100.0, 111.0]):
                    with self.assertRaisesRegex(
                        CodeGuardError, "Unable to read local Git-index blob"
                    ):
                        read_index_blob(self.context, self.entry, max_bytes=limit)
                proc.wait.assert_called()
                self.assertTrue(proc.stdout.closed)

    def test_oversize_skips_without_retaining_prefix(self):
        proc = fake_process(b"synthetic-fixture", running=True)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            result = read_index_blob(self.context, self.entry, max_bytes=3)
        self.assertEqual(result.status, "oversize")
        self.assertIsNone(result.content)
        proc.kill.assert_called()
        proc.wait.assert_called()
        self.assertTrue(proc.stdout.closed)

    def test_oversize_from_already_failed_git_is_not_a_skip(self):
        # The subprocess can exit nonzero after writing more than the cap.
        # A completed failure is not a benign oversized object.
        proc = fake_process(b"PRIVATE_BLOB_OVER_LIMIT", code=1)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   return_value=proc):
            if os.name == "posix":
                failed = SimpleNamespace(si_pid=proc.pid, si_code=os.CLD_EXITED,
                                         si_status=1)
                with patch("codeguard.scanners.blob_reader.os.waitid",
                           return_value=failed):
                    with self.assertRaises(CodeGuardError) as caught:
                        read_index_blob(self.context, self.entry, max_bytes=3)
            else:
                proc.poll.return_value = 1
                with self.assertRaises(CodeGuardError) as caught:
                    read_index_blob(self.context, self.entry, max_bytes=3)
        self.assertEqual(str(caught.exception),
                         "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_BLOB", str(caught.exception))
        proc.wait.assert_called()
        self.assertTrue(proc.stdout.closed)

    @unittest.skipUnless(os.name == "posix", "POSIX waitid guard")
    def test_oversize_rejects_pre_reaped_child_even_with_success_waitid(self):
        # A synthetic or prematurely reaped leader cannot authorize an
        # ordinary oversize result merely because waitid reports success.
        proc = fake_process(b"PRIVATE_OVERSIZE_BYTES", code=0)
        proc.returncode = 0
        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   return_value=proc), \
             patch("codeguard.scanners.blob_reader.os.waitid") as waitid:
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(self.context, self.entry, max_bytes=3)
        self.assertEqual(str(caught.exception),
                         "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_OVERSIZE", str(caught.exception))
        waitid.assert_not_called()
        proc.wait.assert_called()
        self.assertTrue(proc.stdout.closed)

    @unittest.skipUnless(os.name == "posix", "waitid is POSIX-only")
    def test_oversize_waitid_failure_is_sanitized_and_reaped(self):
        # A lost or prematurely reaped child cannot certify an ordinary
        # oversized blob. Reject it without leaking subprocess diagnostics.
        proc = fake_process(b"PRIVATE_OVERSIZE_BYTES", running=True)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   return_value=proc), \
             patch("codeguard.scanners.blob_reader.os.waitid",
                   side_effect=ChildProcessError("PRIVATE_REAP_DETAIL")):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(self.context, self.entry, max_bytes=2)
        self.assertEqual(str(caught.exception),
                         "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_REAP_DETAIL", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertEqual(proc.wait.call_count, 1)
        cleanup_timeout = proc.wait.call_args.kwargs["timeout"]
        self.assertGreaterEqual(cleanup_timeout, 0.0)
        self.assertLessEqual(cleanup_timeout, 1.0)
        self.assertTrue(proc.stdout.closed)


    def test_indexblob_subclass_is_rejected_before_git_launch(self):
        class DerivedIndexBlob(IndexBlob):
            pass

        derived = DerivedIndexBlob(b"synthetic.txt", DUMMY_OID)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen") as popen:
            with self.assertRaisesRegex(
                CodeGuardError, r"^Invalid local Git-index object identifier\.$"
            ):
                read_index_blob(self.context, derived)
        popen.assert_not_called()

    def test_invalid_limit_or_oid_fails_before_process(self):
        with patch("codeguard.scanners.blob_reader.subprocess.Popen") as popen:
            for limit in (0, -1, MAX_BLOB_BYTES + 1, True, 1.5):
                with self.subTest(limit=limit), self.assertRaises(CodeGuardError):
                    read_index_blob(self.context, self.entry, max_bytes=limit)
            with self.assertRaises(CodeGuardError):
                read_index_blob(self.context, IndexBlob(b"x", "not-an-oid"))
            with self.assertRaises(CodeGuardError):
                read_index_blob(self.context, IndexBlob(b"x", None))
            # SHA-256 repositories use 64-character OIDs, but uppercase,
            # shell metacharacters, and trailing newlines must be rejected
            # before launching Git (never interpolate an untrusted OID).
            for invalid_oid in ("A" * 40, "A" * 64, "a" * 39 + ";",
                                "a" * 40 + "\n", "a" * 63 + "g"):
                with self.subTest(oid=invalid_oid), self.assertRaises(CodeGuardError):
                    read_index_blob(self.context, IndexBlob(b"x", invalid_oid))
            popen.assert_not_called()

    def test_non_git_context_fails_closed(self):
        with self.assertRaises(CodeGuardError):
            read_index_blob(ScanContext(root=Path("."), git_root=None), self.entry)

    def test_launch_and_exit_failures_do_not_echo_details(self):
        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   side_effect=OSError("synthetic-private-diagnostic")):
            with self.assertRaisesRegex(CodeGuardError, "Unable to read") as raised:
                read_index_blob(self.context, self.entry)
        self.assertNotIn("synthetic-private-diagnostic", str(raised.exception))
        proc = fake_process(b"synthetic-private-diagnostic", code=1)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            with self.assertRaisesRegex(CodeGuardError, "Unable to read") as raised:
                read_index_blob(self.context, self.entry)
        self.assertNotIn("synthetic-private-diagnostic", str(raised.exception))

    def test_timeout_during_oversize_is_failure_not_skip(self):
        proc = fake_process(b"synthetic-fixture", code=-9, running=True)

        class ImmediateTimer:
            daemon = True

            def __init__(self, delay, callback):
                self.callback = callback

            def start(self):
                self.callback()

            def cancel(self):
                pass

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            with patch("codeguard.scanners.blob_reader.threading.Timer", ImmediateTimer):
                with self.assertRaisesRegex(CodeGuardError, "Unable to read"):
                    read_index_blob(self.context, self.entry, max_bytes=2)
        proc.kill.assert_called()

    def test_watchdog_poll_failure_still_kills_and_fails_closed(self):
        # A broken process handle must not crash the timer thread and leave
        # a blocking stdout read without any attempt to terminate Git.
        proc = fake_process(b"synthetic-private-data", running=True)
        proc.poll.side_effect = RuntimeError("PRIVATE_WATCHDOG_POLL")

        class ImmediateTimer:
            daemon = True

            def __init__(self, delay, callback):
                self.callback = callback

            def start(self):
                self.callback()

            def cancel(self):
                pass

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            with patch("codeguard.scanners.blob_reader.threading.Timer", ImmediateTimer):
                with self.assertRaises(CodeGuardError) as caught:
                    read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_WATCHDOG_POLL", str(caught.exception))
        proc.kill.assert_called()
        proc.wait.assert_called_with(timeout=1)
        self.assertTrue(proc.stdout.closed)

    def test_watchdog_event_signal_failure_still_terminates_child(self):
        # Event.set() can fail on a synthetic/broken synchronization handle.
        # The watchdog must still kill Git and the caller must fail closed.
        proc = fake_process(b"private-fixture", running=True)
        event = Mock()
        event.set.side_effect = RuntimeError("PRIVATE_EVENT_SIGNAL")
        event.is_set.return_value = True

        class ImmediateTimer:
            daemon = True

            def __init__(self, delay, callback):
                self.callback = callback

            def start(self):
                self.callback()

            def cancel(self):
                pass

        with patch("codeguard.scanners.blob_reader.threading.Event", return_value=event):
            with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
                with patch("codeguard.scanners.blob_reader.threading.Timer", ImmediateTimer):
                    with self.assertRaises(CodeGuardError) as caught:
                        read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_EVENT_SIGNAL", str(caught.exception))
        proc.kill.assert_called()
        proc.wait.assert_called()
        self.assertTrue(proc.stdout.closed)

    def test_watchdog_signal_failure_cannot_accept_successful_blob(self):
        # A failed Event.set() must not turn an expired read into success,
        # even when the synthetic child reports exit 0 and Event.is_set() is false.
        proc = fake_process(b"synthetic-private-data", code=0, running=True)
        event = Mock()
        event.set.side_effect = RuntimeError("PRIVATE_EVENT_SIGNAL")
        event.is_set.return_value = False

        class ImmediateTimer:
            daemon = True

            def __init__(self, delay, callback):
                self.callback = callback

            def start(self):
                self.callback()

            def cancel(self):
                pass

        with patch("codeguard.scanners.blob_reader.threading.Event", return_value=event):
            with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
                with patch("codeguard.scanners.blob_reader.threading.Timer", ImmediateTimer):
                    with self.assertRaises(CodeGuardError) as caught:
                        read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        proc.kill.assert_called()
        proc.wait.assert_called()
        self.assertTrue(proc.stdout.closed)

    def test_read_finished_initialization_failure_never_spawns_git(self):
        # All watchdog state must be created before Popen. If the completion
        # event cannot be initialized, Git must never be spawned.
        with patch("codeguard.scanners.blob_reader.threading.Event") as event_factory:
            event_factory.side_effect = [Mock(), RuntimeError("PRIVATE_COMPLETION_EVENT")]
            with patch("codeguard.scanners.blob_reader.subprocess.Popen") as popen:
                with self.assertRaises(CodeGuardError) as caught:
                    read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception),
                         "Unable to read local Git-index blob.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        popen.assert_not_called()

    def test_event_initialization_failure_never_spawns_git(self):
        # Watchdog setup must happen before Popen, not after child creation.
        with patch("codeguard.scanners.blob_reader.threading.Event",
                   side_effect=RuntimeError("PRIVATE_EVENT_MARKER")):
            with patch("codeguard.scanners.blob_reader.subprocess.Popen") as popen:
                with self.assertRaises(CodeGuardError) as caught:
                    read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        popen.assert_not_called()

    def test_stdout_accessor_failure_cannot_mask_timer_start_error(self):
        # The child exists but its stdout property raises during cleanup.
        # Preserve the sanitized timer-start error and still reap the child.
        from unittest.mock import PropertyMock

        proc = fake_process(b"private-blob", running=True)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
             patch("codeguard.scanners.blob_reader.threading.Timer") as timer, \
             patch.object(type(proc), "stdout", new_callable=PropertyMock,
                          create=True) as stdout:
            timer.return_value.start.side_effect = RuntimeError("PRIVATE_TIMER_START")
            stdout.side_effect = OSError("PRIVATE_STDOUT_ACCESS")
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        proc.kill.assert_called()
        proc.wait.assert_called()

    def test_timer_constructor_failure_after_spawn_reaps_child(self):
        # The process exists before Timer(...) is constructed. A constructor
        # failure must still terminate/reap Git and close its stdout pipe.
        proc = fake_process(b"PRIVATE_BLOB_BYTES", running=True)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
             patch("codeguard.scanners.blob_reader.threading.Timer",
                   side_effect=RuntimeError("PRIVATE_TIMER_CONSTRUCTOR")):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_TIMER_CONSTRUCTOR", str(caught.exception))
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_count, 1)
        cleanup_timeout = proc.wait.call_args.kwargs["timeout"]
        self.assertGreaterEqual(cleanup_timeout, 0.0)
        self.assertLessEqual(cleanup_timeout, 1.0)
        self.assertTrue(proc.stdout.closed)

    def test_timer_daemon_configuration_failure_reaps_child(self):
        # A watchdog setup failure after Popen must reap Git and close stdout.
        proc = fake_process(b"PRIVATE_BLOB_BYTES", running=True)

        class BrokenTimer:
            def __init__(self, delay, callback):
                pass

            @property
            def daemon(self):
                return False

            @daemon.setter
            def daemon(self, value):
                raise RuntimeError("PRIVATE_DAEMON_CONFIG")

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
             patch("codeguard.scanners.blob_reader.threading.Timer", BrokenTimer):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_DAEMON_CONFIG", str(caught.exception))
        proc.kill.assert_called_once_with()
        self.assertEqual(proc.wait.call_count, 1)
        cleanup_timeout = proc.wait.call_args.kwargs["timeout"]
        self.assertGreaterEqual(cleanup_timeout, 0.0)
        self.assertLessEqual(cleanup_timeout, 1.0)
        self.assertTrue(proc.stdout.closed)

    def test_timer_start_failure_reaps_child_and_sanitizes_error(self):
        # Popen succeeded, but starting the watchdog failed: never orphan Git.
        proc = fake_process(b"synthetic-private-data", running=True)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            with patch("codeguard.scanners.blob_reader.threading.Timer") as timer:
                timer.return_value.start.side_effect = RuntimeError("synthetic-private-timer-error")
                with self.assertRaisesRegex(
                    CodeGuardError, r"^Unable to read local Git-index blob\.$"
                ) as raised:
                    read_index_blob(self.context, self.entry)
        self.assertNotIn("synthetic-private", str(raised.exception))
        proc.kill.assert_called_once_with()
        self.assertEqual(proc.wait.call_count, 1)
        cleanup_timeout = proc.wait.call_args.kwargs["timeout"]
        self.assertGreaterEqual(cleanup_timeout, 0.0)
        self.assertLessEqual(cleanup_timeout, 1.0)
        self.assertTrue(proc.stdout.closed)
        # start() may have scheduled the callback before raising; cancel it.
        timer.return_value.cancel.assert_called_once_with()

    def test_timer_start_failure_publishes_completion_before_cancel(self):
        # A Timer.start() implementation may schedule its callback and then
        # raise. Cleanup must publish completion before cancel() so a queued
        # watchdog callback cannot kill a child during teardown.
        proc = fake_process(b"synthetic-private-data", running=True)
        events = []

        class TimerThatRaisesAfterScheduling:
            daemon = True

            def __init__(self, delay, callback):
                self.callback = callback

            def start(self):
                events.append("start")
                raise RuntimeError("synthetic-private-timer-error")

            def cancel(self):
                events.append("cancel")

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
             patch("codeguard.scanners.blob_reader.threading.Timer",
                   TimerThatRaisesAfterScheduling), \
             patch("codeguard.scanners.blob_reader.threading.Event") as event_factory:
            completion = Mock()
            completion.is_set.return_value = False

            def publish_completion():
                events.append("publish")
            completion.set.side_effect = publish_completion
            event_factory.return_value = completion

            with self.assertRaisesRegex(
                CodeGuardError, r"^Unable to read local Git-index blob\.$"
            ):
                read_index_blob(self.context, self.entry)

        self.assertEqual(events, ["start", "publish", "cancel"])
        completion.set.assert_called_once_with()
        proc.kill.assert_called_once_with()
        self.assertEqual(proc.wait.call_count, 1)
        cleanup_timeout = proc.wait.call_args.kwargs["timeout"]
        self.assertGreaterEqual(cleanup_timeout, 0.0)
        self.assertLessEqual(cleanup_timeout, 1.0)
        self.assertTrue(proc.stdout.closed)

    def test_timer_cancel_failure_still_reaps_child_and_closes_pipe(self):
        # A broken timer cancellation must not interrupt process cleanup.
        proc = fake_process(b"private-fixture", running=True)
        proc.stdout = Mock()
        proc.stdout.read.side_effect = OSError("PRIVATE_READ_MARKER")
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            with patch("codeguard.scanners.blob_reader.threading.Timer") as timer:
                timer.return_value.cancel.side_effect = RuntimeError("PRIVATE_CANCEL_MARKER")
                with self.assertRaises(CodeGuardError) as caught:
                    read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_CANCEL_MARKER", str(caught.exception))
        timer.return_value.cancel.assert_called_once()
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_count, 1)
        cleanup_timeout = proc.wait.call_args.kwargs["timeout"]
        self.assertGreaterEqual(cleanup_timeout, 0.0)
        self.assertLessEqual(cleanup_timeout, 1.0)
        proc.stdout.close.assert_called_once()

    def test_cleanup_poll_and_close_failures_preserve_sanitized_error(self):
        # An already-failing read must not expose private process diagnostics
        # if both poll() and stdout.close() also fail during cleanup.
        proc = fake_process(b"", running=True)
        proc.stdout = Mock()
        proc.stdout.read.side_effect = OSError("PRIVATE_READ_MARKER")
        proc.stdout.close.side_effect = RuntimeError("PRIVATE_CLOSE_MARKER")
        proc.poll.side_effect = ValueError("PRIVATE_POLL_MARKER")
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        proc.kill.assert_called()
        proc.wait.assert_called_with(timeout=1)
        proc.stdout.close.assert_called_once()

    def test_read_failure_is_sanitized_and_reaped(self):
        proc = fake_process(b"", running=True)
        proc.stdout = Mock()
        proc.stdout.read.side_effect = OSError("synthetic-private-diagnostic")
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            with self.assertRaisesRegex(CodeGuardError, "Unable to read") as raised:
                read_index_blob(self.context, self.entry)
        self.assertNotIn("synthetic-private-diagnostic", str(raised.exception))
        proc.kill.assert_called()
        proc.stdout.close.assert_called()

    def test_subprocess_error_during_wait_and_cleanup_is_sanitized(self):
        # SubprocessError is broader than TimeoutExpired; broken handles
        # must never leak private details or skip bounded cleanup.
        proc = fake_process(b"synthetic-private-content", running=True)
        proc.wait.side_effect = subprocess.SubprocessError("PRIVATE_WAIT_MARKER")
        proc.poll.side_effect = subprocess.SubprocessError("PRIVATE_POLL_MARKER")
        proc.kill.side_effect = subprocess.SubprocessError("PRIVATE_KILL_MARKER")
        # Exercise the wait() path directly; POSIX uses waitid(WNOWAIT).
        with patch("codeguard.scanners.blob_reader.os.name", "nt"), \
             patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        proc.kill.assert_called()
        proc.wait.assert_called()
        self.assertTrue(proc.stdout.closed)

    def test_failed_kill_does_not_allow_unbounded_reap(self):
        proc = fake_process(b"", running=True)
        proc.stdout = Mock()
        proc.stdout.read.side_effect = OSError("synthetic private read failure")
        proc.kill.side_effect = OSError("synthetic private kill failure")
        proc.wait.side_effect = subprocess.TimeoutExpired(cmd="git", timeout=10)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            with self.assertRaisesRegex(CodeGuardError, "^Unable to read local Git-index blob\.$") as raised:
                read_index_blob(self.context, self.entry)
        self.assertNotIn("synthetic private", str(raised.exception))
        proc.wait.assert_called_once()
        cleanup_timeout = proc.wait.call_args.kwargs["timeout"]
        self.assertGreaterEqual(cleanup_timeout, 0.0)
        self.assertLessEqual(cleanup_timeout, 1.0)
        proc.stdout.close.assert_called_once_with()

    def test_completed_stdout_with_stuck_git_wait_is_bounded_and_sanitized(self):
        # A successful pipe read does not prove Git exited. A failed watchdog
        # kill must not leave process.wait() blocking indefinitely.
        proc = fake_process(b"synthetic-private-data", running=True)
        proc.wait.side_effect = subprocess.TimeoutExpired(cmd="git", timeout=10)
        # Exercise the wait() path directly; POSIX uses waitid(WNOWAIT).
        with patch("codeguard.scanners.blob_reader.os.name", "nt"), \
             patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            with self.assertRaisesRegex(
                CodeGuardError, r"^Unable to read local Git-index blob\.$"
            ) as raised:
                read_index_blob(self.context, self.entry)
        self.assertNotIn("synthetic-private", str(raised.exception))
        self.assertGreaterEqual(proc.wait.call_count, 1)
        self.assertEqual(proc.wait.call_args.kwargs["timeout"], 1)
        proc.kill.assert_called_once_with()
        self.assertTrue(proc.stdout.closed)

    def test_clock_failure_after_spawn_reaps_child_and_sanitizes(self):
        # A broken monotonic clock must not escape before the finally block.
        proc = fake_process(b"", running=True)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   return_value=proc), \
             patch("codeguard.scanners.blob_reader.time.monotonic",
                   side_effect=RuntimeError("PRIVATE_CLOCK_DETAIL")):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception),
                         "Unable to read local Git-index blob.")
        self.assertIsNone(caught.exception.__cause__)
        proc.kill.assert_called()
        proc.wait.assert_called()
        self.assertTrue(proc.stdout.closed)

    @unittest.skipUnless(os.name == "posix", "waitid is POSIX-only")
    def test_waitid_nonzero_exit_fails_closed_and_reaps(self):
        # A readable blob is not sufficient: Git must exit successfully.
        # WNOWAIT must not turn an unsuccessful child into accepted bytes.
        proc = fake_process(b"PRIVATE_BLOB_BYTES")
        status = SimpleNamespace(si_pid=proc.pid, si_code=os.CLD_EXITED,
                                 si_status=1)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen",
                   return_value=proc), \
             patch("codeguard.scanners.blob_reader.os.waitid",
                   return_value=status):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception),
                         "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_BLOB_BYTES", str(caught.exception))
        self.assertEqual(proc.wait.call_count, 1)
        cleanup_timeout = proc.wait.call_args.kwargs["timeout"]
        self.assertGreaterEqual(cleanup_timeout, 0.0)
        self.assertLessEqual(cleanup_timeout, 1.0)
        self.assertTrue(proc.stdout.closed)

    def test_watchdog_completion_probe_failure_still_kills_child(self):
        # A broken completion probe must not let the watchdog thread exit
        # before enforcing the timeout and terminating the child.
        proc = fake_process(b"", running=True)

        class ProbeBrokenEvent:
            def is_set(self):
                raise RuntimeError("PRIVATE_COMPLETION_PROBE")

            def set(self):
                pass

        class ImmediateTimer:
            daemon = True

            def __init__(self, delay, callback):
                self.callback = callback

            def start(self):
                self.callback()

            def cancel(self):
                pass

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
             patch("codeguard.scanners.blob_reader.threading.Timer", ImmediateTimer), \
             patch("codeguard.scanners.blob_reader.threading.Event",
                   return_value=ProbeBrokenEvent()):
            with self.assertRaisesRegex(CodeGuardError, "Unable to read"):
                read_index_blob(self.context, self.entry)

        proc.kill.assert_called()
        proc.wait.assert_called()
        self.assertTrue(proc.stdout.closed)

    def test_timeout_kills_and_fails_closed(self):
        proc = fake_process(b"", code=-9, running=True)

        class ImmediateTimer:
            daemon = True

            def __init__(self, delay, callback):
                self.callback = callback

            def start(self):
                self.callback()

            def cancel(self):
                pass

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            with patch("codeguard.scanners.blob_reader.threading.Timer", ImmediateTimer):
                with self.assertRaisesRegex(CodeGuardError, "Unable to read"):
                    read_index_blob(self.context, self.entry)
        proc.kill.assert_called()


    def test_missing_stdout_after_timer_start_fails_closed_and_cleans_up(self):
        # A process can be created successfully but expose no stdout stream.
        # The reader must fail closed after the watchdog starts and still
        # terminate/reap the child without leaking an internal detail.
        proc = fake_process(b"private-fixture", running=True)
        proc.stdout = None

        class StartedTimer:
            daemon = True

            def __init__(self, delay, callback):
                self.callback = callback

            def start(self):
                pass

            def cancel(self):
                pass

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
             patch("codeguard.scanners.blob_reader.threading.Timer", StartedTimer):
            with self.assertRaisesRegex(
                CodeGuardError, r"^Unable to read local Git-index blob\.$"
            ) as caught:
                read_index_blob(self.context, self.entry)

        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        proc.kill.assert_called_once_with()
        self.assertEqual(proc.wait.call_count, 1)
        cleanup_timeout = proc.wait.call_args.kwargs["timeout"]
        self.assertGreaterEqual(cleanup_timeout, 0.0)
        self.assertLessEqual(cleanup_timeout, 1.0)

    def test_overflow_from_watchdog_setup_is_sanitized_and_reaped(self):
        # Platform/runtime overflow failures after Popen must not leak details
        # or bypass child cleanup.
        proc = fake_process(b"PRIVATE_BLOB_BYTES", running=True)
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
             patch("codeguard.scanners.blob_reader.time.monotonic", side_effect=OverflowError("PRIVATE_OVERFLOW")):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(self.context, self.entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_OVERFLOW", str(caught.exception))
        proc.kill.assert_called()
        proc.wait.assert_called()
        cleanup_timeout = proc.wait.call_args.kwargs["timeout"]
        self.assertGreaterEqual(cleanup_timeout, 0.0)
        self.assertLessEqual(cleanup_timeout, 1.0)
        self.assertTrue(proc.stdout.closed)


    def test_cleanup_wait_uses_remaining_deadline_after_slow_read(self):
        # Cleanup must reuse the read deadline instead of adding a fresh full
        # timeout after stdout consumption has already consumed most of it.
        proc = fake_process(b"synthetic-private-data", running=True)
        monotonic_values = itertools.chain([100.0, 100.6, 100.9, 100.95], itertools.repeat(100.95))
        waitid_ctx = (
            patch("codeguard.scanners.blob_reader.os.waitid", side_effect=OSError("still running"))
            if os.name == "posix"
            else patch("codeguard.scanners.blob_reader.os.waitid", side_effect=OSError("still running"), create=True)
        )
        with patch("codeguard.scanners.blob_reader.GIT_TIMEOUT_SECONDS", 1), \
             patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
             waitid_ctx, \
             patch("codeguard.scanners.blob_reader.time.monotonic", side_effect=lambda: next(monotonic_values)):
            with self.assertRaises(CodeGuardError):
                read_index_blob(self.context, self.entry)
        self.assertTrue(proc.wait.call_args)
        cleanup_timeout = proc.wait.call_args.kwargs["timeout"]
        self.assertGreaterEqual(cleanup_timeout, 0.0)
        self.assertLessEqual(cleanup_timeout, 1.0)
        self.assertLess(cleanup_timeout, 1.0)


    def test_timer_cancel_failure_does_not_skip_child_cleanup(self):
        # A timer implementation may fail while being cancelled after the
        # reader has already failed. Cleanup must still kill, reap, and close
        # the child process without exposing the timer failure.
        proc = fake_process(b"private-timer-fixture", running=True)

        class CancelFailTimer:
            daemon = True

            def __init__(self, delay, callback):
                self.callback = callback

            def start(self):
                pass

            def cancel(self):
                raise RuntimeError("PRIVATE_TIMER_CANCEL_FAILURE")

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
             patch("codeguard.scanners.blob_reader.threading.Timer", CancelFailTimer), \
             patch("codeguard.scanners.blob_reader.time.monotonic", side_effect=itertools.chain([100.0, 111.0], itertools.repeat(111.1))):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(self.context, self.entry)

        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("PRIVATE_TIMER_CANCEL_FAILURE", str(caught.exception))
        proc.kill.assert_called()
        proc.wait.assert_called()
        self.assertTrue(proc.stdout.closed)


@unittest.skipUnless(shutil.which("git"), "Git is required")
class BlobReaderGitFixtureTests(unittest.TestCase):
    def test_index_bytes_are_not_working_tree_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            path = root / "synthetic.txt"
            path.write_bytes(b"SYNTHETIC_STAGED_A\n")
            subprocess.run(["git", "-C", str(root), "add", "synthetic.txt"], check=True)
            path.write_bytes(b"SYNTHETIC_UNSTAGED_B\n")
            context = create_context(root, staged=True)
            entries = regular_index_blobs(context, staged_only=True)
            self.assertEqual(len(entries), 1)
            result = read_index_blob(context, entries[0])
            self.assertEqual(result.status, "read")
            self.assertEqual(result.content, b"SYNTHETIC_STAGED_A\n")

    def test_real_blob_size_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            (root / "synthetic.txt").write_bytes(b"x" * 12)
            subprocess.run(["git", "-C", str(root), "add", "synthetic.txt"], check=True)
            context = create_context(root)
            entry = regular_index_blobs(context)[0]
            self.assertEqual(read_index_blob(context, entry, max_bytes=12).content, b"x" * 12)
            skipped = read_index_blob(context, entry, max_bytes=11)
            self.assertEqual((skipped.status, skipped.content), ("oversize", None))

if __name__ == "__main__":
    unittest.main()
