import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError, ScanContext
from codeguard.scanners.blob_reader import read_index_blob
from codeguard.scanners.index_blobs import IndexBlob


class TimerStartFailureCleanupTests(unittest.TestCase):
    def test_timer_start_failure_still_cleans_up_child(self):
        process = Mock()
        process.pid = 321
        process.returncode = None
        process.poll.return_value = None
        process.stdout = Mock()
        process.stdout.read.side_effect = AssertionError("read must not start")

        timer = Mock()
        timer.start.side_effect = RuntimeError("timer start failed")

        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="0" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.os.killpg", create=True):
            with self.assertRaises(CodeGuardError):
                read_index_blob(context, entry)

        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_timer_daemon_configuration_failure_still_cleans_up_child(self):
        process = Mock()
        process.pid = 322
        process.returncode = None
        process.poll.return_value = None
        process.stdout = Mock()
        process.stdout.read.side_effect = AssertionError("read must not start")

        class BrokenTimer:
            def __init__(self):
                self.cancel = Mock()
                self.start = Mock(side_effect=AssertionError("start must not run"))

            @property
            def daemon(self):
                return False

            @daemon.setter
            def daemon(self, value):
                raise RuntimeError("daemon configuration failed")

        timer = BrokenTimer()
        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="0" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.os.killpg", create=True):
            with self.assertRaises(CodeGuardError):
                read_index_blob(context, entry)

        timer.cancel.assert_called_once()
        timer.start.assert_not_called()
        process.kill.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_blob_subprocess_disables_descriptor_inheritance(self):
        process = Mock()
        process.pid = 901
        process.returncode = 0
        process.poll.return_value = 0
        process.stdout = Mock()
        process.stdout.read.side_effect = [b"safe", b""]

        timer = Mock()

        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="4" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process) as popen, \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.time.monotonic", side_effect=[0.0, 0.1, 0.2, 0.3, 0.4, 0.5]), \
             patch("codeguard.scanners.blob_reader.os.name", "nt"):
            result = read_index_blob(context, entry)

        self.assertEqual(result.content, b"safe")
        self.assertTrue(popen.call_args.kwargs["close_fds"])

    def test_synthetic_poll_result_keeps_bounded_reap_window(self):
        process = Mock()
        process.pid = 654
        process.returncode = None
        process.poll.return_value = Mock(name="synthetic_exit")
        process.stdout = Mock()

        timer = Mock()

        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="1" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.os.killpg", create=True):
            with self.assertRaises(CodeGuardError):
                read_index_blob(context, entry)

        process.wait.assert_called()
        timeout = process.wait.call_args.kwargs.get("timeout")
        self.assertIsNotNone(timeout)
        self.assertGreaterEqual(timeout, 0.1)

    def test_timer_cancel_failure_does_not_skip_child_cleanup(self):
        process = Mock()
        process.pid = 777
        process.returncode = None
        process.poll.return_value = None
        process.stdout = Mock()
        process.stdout.read.side_effect = AssertionError("read must not start")

        timer = Mock()
        timer.start.side_effect = RuntimeError("timer start failed")
        timer.cancel.side_effect = RuntimeError("timer cancel failed")

        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="2" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.os.killpg", create=True):
            with self.assertRaises(CodeGuardError):
                read_index_blob(context, entry)

        process.kill.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_monotonic_failure_after_spawn_still_cleans_up_child(self):
        process = Mock()
        process.pid = 888
        process.returncode = None
        process.poll.return_value = None
        process.stdout = Mock()
        process.stdout.read.side_effect = AssertionError("read must not start")

        timer = Mock()

        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="3" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.time.monotonic", side_effect=OSError("clock unavailable")), \
             patch("codeguard.scanners.blob_reader.os.killpg", create=True):
            with self.assertRaises(CodeGuardError):
                read_index_blob(context, entry)

        process.kill.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()


    def test_nonzero_git_exit_after_bounded_read_fails_closed(self):
        process = Mock()
        process.pid = 990
        process.returncode = None
        process.poll.return_value = None
        process.stdout = Mock()
        process.stdout.read.side_effect = [b"partial", b""]

        class ExitStatus:
            si_pid = 990
            si_code = 1
            si_status = 128

        timer = Mock()

        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="5" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.os.name", "posix"), \
             patch("codeguard.scanners.blob_reader.os.waitid", return_value=ExitStatus(), create=True), \
             patch("codeguard.scanners.blob_reader.signal.SIGKILL", 9, create=True), \
             patch("codeguard.scanners.blob_reader.os.killpg", create=True):
            with self.assertRaises(CodeGuardError):
                read_index_blob(context, entry)

        process.kill.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()


    def test_stdout_close_failure_does_not_mask_sanitized_error(self):
        process = Mock()
        process.pid = 991
        process.returncode = None
        process.poll.return_value = None
        process.stdout = Mock()
        process.stdout.read.side_effect = AssertionError("read must not start")
        process.stdout.close.side_effect = OSError("close failed")

        timer = Mock()
        timer.start.side_effect = RuntimeError("timer start failed")

        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="6" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.os.killpg", create=True):
            with self.assertRaisesRegex(CodeGuardError, "Unable to read local Git-index blob"):
                read_index_blob(context, entry)

        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()


    def test_timer_and_stdout_cleanup_failures_preserve_child_cleanup(self):
        process = Mock()
        process.pid = 992
        process.returncode = None
        process.poll.return_value = None
        process.stdout = Mock()
        process.stdout.read.side_effect = AssertionError("read must not start")
        process.stdout.close.side_effect = OSError("close failed")

        timer = Mock()
        timer.start.side_effect = RuntimeError("timer start failed")
        timer.cancel.side_effect = RuntimeError("cancel failed")

        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="7" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.os.killpg", create=True):
            with self.assertRaisesRegex(CodeGuardError, "Unable to read local Git-index blob"):
                read_index_blob(context, entry)

        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()


    def test_malformed_git_root_is_sanitized_before_spawn(self):
        class BrokenPath:
            def __fspath__(self):
                raise RuntimeError("private-path-conversion")

        context = ScanContext(root=Path("/tmp/repo"), git_root=BrokenPath())
        entry = IndexBlob(path=b"tracked.txt", object_id="9" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen") as popen:
            with self.assertRaisesRegex(CodeGuardError, "Unable to read local Git-index blob"):
                read_index_blob(context, entry)

        popen.assert_not_called()

    def test_reap_failure_does_not_mask_sanitized_error_or_skip_stdout_close(self):
        process = Mock()
        process.pid = 993
        process.returncode = None
        process.poll.return_value = None
        process.wait.side_effect = RuntimeError("reap failed")
        process.stdout = Mock()
        process.stdout.read.side_effect = AssertionError("read must not start")

        timer = Mock()
        timer.start.side_effect = RuntimeError("timer start failed")

        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="8" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.os.killpg", create=True):
            with self.assertRaisesRegex(CodeGuardError, "Unable to read local Git-index blob"):
                read_index_blob(context, entry)

        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()

    def test_non_string_git_root_is_sanitized_before_spawn(self):
        class InvalidPath:
            def __fspath__(self):
                return 123

        context = ScanContext(root=Path("/tmp/repo"), git_root=InvalidPath())
        entry = IndexBlob(path=b"tracked.txt", object_id="a" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen") as popen:
            with self.assertRaisesRegex(CodeGuardError, "Unable to read local Git-index blob"):
                read_index_blob(context, entry)

        popen.assert_not_called()


    def test_waitid_failure_after_read_is_sanitized_and_cleaned(self):
        process = Mock()
        process.pid = 994
        process.returncode = None
        process.poll.return_value = None
        process.stdout = Mock()
        process.stdout.read.side_effect = [b"safe", b""]

        timer = Mock()

        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="b" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.os.name", "posix"), \
             patch("codeguard.scanners.blob_reader.os.waitid", side_effect=OSError("waitid failed"), create=True), \
             patch("codeguard.scanners.blob_reader.signal.SIGKILL", 9, create=True), \
             patch("codeguard.scanners.blob_reader.os.killpg", create=True):
            with self.assertRaisesRegex(CodeGuardError, "Unable to read local Git-index blob"):
                read_index_blob(context, entry)

        process.kill.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()


    def test_missing_stdout_stream_fails_closed_and_cleans_up(self):
        process = Mock()
        process.pid = 995
        process.returncode = None
        process.poll.return_value = None
        process.stdout = None

        timer = Mock()

        context = ScanContext(root=Path("/tmp/repo"), git_root="/tmp/repo")
        entry = IndexBlob(path=b"tracked.txt", object_id="c" * 40)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.os.killpg", create=True):
            with self.assertRaisesRegex(CodeGuardError, "Unable to read local Git-index blob"):
                read_index_blob(context, entry)

        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called()

if __name__ == "__main__":
    unittest.main()
