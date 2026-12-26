"""Synthetic checks for bounded local Git-index command output."""
import io
import unittest
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners.index_blobs import _read_index_output


class SizedReader(io.BytesIO):
    requested = None

    def read(self, size=-1):
        self.requested = size
        return super().read(size)


class BoundedIndexReaderTests(unittest.TestCase):
    def test_stdout_read_has_fixed_limit(self):
        proc = Mock()
        reader = SizedReader(b"x" * 100)
        proc.stdout = reader
        proc.poll.return_value = None
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
            with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", 8):
                with self.assertRaisesRegex(CodeGuardError, "supported output limit"):
                    _read_index_output(".")
        self.assertEqual(reader.requested, 9)
        proc.kill.assert_called()

    def test_exact_limit_is_accepted_without_truncation(self):
        proc = Mock()
        reader = SizedReader(b"12345678")
        proc.stdout = reader
        proc.poll.return_value = 0
        proc.returncode = 0
        with patch("codeguard.scanners.index_blobs.os.name", "nt"):
            with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
                with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", 8):
                    self.assertEqual(_read_index_output("."), b"12345678")
        # Exact-limit input requires a final one-byte read to prove EOF.
        self.assertEqual(reader.requested, 1)
        proc.kill.assert_not_called()

    def test_successful_parent_still_cleans_up_posix_process_group(self):
        import os
        import signal
        if os.name != "posix":
            self.skipTest("POSIX process-group cleanup")
        proc = Mock()
        proc.pid = 12345
        proc.stdout = io.BytesIO(b"valid\\0")
        proc.poll.return_value = 0
        proc.returncode = None
        # A successful leader must remain waitable until group cleanup.
        from types import SimpleNamespace
        status = SimpleNamespace(si_pid=12345, si_code=os.CLD_EXITED, si_status=0)
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
            with patch("codeguard.scanners.index_blobs.os.waitid", return_value=status):
                with patch("codeguard.scanners.index_blobs.os.killpg") as kill_group:
                    self.assertEqual(_read_index_output("."), b"valid\\0")
        kill_group.assert_called_once_with(12345, signal.SIGKILL)
        proc.wait.assert_called_once_with(timeout=1)

    def test_successful_posix_leader_stays_waitable_until_group_cleanup(self):
        import os
        import shutil
        import signal
        import subprocess
        import tempfile

        if os.name != "posix" or not all(hasattr(os, attr) for attr in
                ("waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT")):
            self.skipTest("POSIX waitid WNOWAIT is required")
        if not shutil.which("git"):
            self.skipTest("Git is required")
        with tempfile.TemporaryDirectory() as root:
            subprocess.run(["git", "init", "-q", root], check=True)
            actual_killpg = os.killpg
            observed = []

            def inspect_then_kill(pid, sig):
                # The direct child has exited normally but must NOT yet have
                # been reaped; otherwise its PGID could already be recycled.
                info = os.waitid(
                    os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
                )
                self.assertIsNotNone(info)
                self.assertEqual(info.si_status, 0)
                self.assertEqual(sig, signal.SIGKILL)
                observed.append(pid)
                return actual_killpg(pid, sig)

            with patch("codeguard.scanners.index_blobs.os.killpg",
                       side_effect=inspect_then_kill):
                self.assertEqual(_read_index_output(root), b"")
            self.assertEqual(len(observed), 1)

    def test_nonzero_git_exit_fails_closed_without_exposing_output(self):
        proc = Mock()
        proc.stdout = io.BytesIO(b"private-path\\0")
        proc.poll.return_value = 1
        proc.returncode = 1
        with patch("codeguard.scanners.index_blobs.os.name", "nt"):
            with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
                with self.assertRaises(CodeGuardError) as caught:
                    _read_index_output(".")
        self.assertNotIn("private-path", str(caught.exception))
        proc.kill.assert_not_called()

    def test_spawn_failure_is_sanitized(self):
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", side_effect=OSError("private-path")):
            with self.assertRaises(CodeGuardError) as caught:
                _read_index_output(".")
        self.assertNotIn("private-path", str(caught.exception))

    def test_timeout_is_a_sanitized_failure(self):
        import subprocess
        import sys
        import time
        real_popen = subprocess.Popen
        child = None

        def spawn(*args, **kwargs):
            nonlocal child
            child = real_popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdin=kwargs["stdin"], stdout=kwargs["stdout"],
                stderr=kwargs["stderr"],
                start_new_session=kwargs["start_new_session"],
            )
            return child

        started = time.monotonic()
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", side_effect=spawn):
            with patch("codeguard.scanners.index_blobs.GIT_TIMEOUT_SECONDS", 0.15):
                with self.assertRaisesRegex(CodeGuardError, "Unable to enumerate"):
                    _read_index_output(".")
        self.assertLess(time.monotonic() - started, 3)
        self.assertIsNotNone(child)
        self.assertIsNotNone(child.poll())

    def test_stdout_closes_early_but_process_exit_obeys_shared_deadline(self):
        import subprocess
        import sys
        import time
        real_popen = subprocess.Popen
        child = None
        started = None

        def spawn(*args, **kwargs):
            nonlocal child, started
            # EOF arrives immediately; the direct child then stays alive.
            child = real_popen(
                [sys.executable, "-c",
                 "import os,time; os.close(1); time.sleep(30)"],
                stdin=kwargs["stdin"], stdout=kwargs["stdout"],
                stderr=kwargs["stderr"],
                start_new_session=kwargs["start_new_session"],
            )
            # The reader deadline starts after Popen returns.
            started = time.monotonic()
            return child

        with patch("codeguard.scanners.index_blobs.subprocess.Popen", side_effect=spawn):
            with patch("codeguard.scanners.index_blobs.GIT_TIMEOUT_SECONDS", 0.2):
                with self.assertRaisesRegex(CodeGuardError, "Unable to enumerate"):
                    _read_index_output(".")
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertIsNotNone(child)
        self.assertIsNotNone(child.poll())

    def test_descendant_held_stdout_does_not_hang(self):
        import os
        import subprocess
        import sys
        import time
        if os.name != "posix":
            self.skipTest("POSIX process-group cleanup")
        real_popen = subprocess.Popen
        # Parent exits; its descendant inherits the pipe and keeps it open.
        script = ("import subprocess,sys; "
                  "subprocess.Popen([sys.executable, '-c', "
                  "'import time; time.sleep(30)'], stdout=sys.stdout);")

        def spawn(*args, **kwargs):
            return real_popen([sys.executable, "-c", script],
                              stdin=kwargs["stdin"], stdout=kwargs["stdout"],
                              stderr=kwargs["stderr"],
                              start_new_session=kwargs["start_new_session"])

        started = time.monotonic()
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", side_effect=spawn):
            with patch("codeguard.scanners.index_blobs.GIT_TIMEOUT_SECONDS", 0.2):
                with self.assertRaisesRegex(CodeGuardError, "Unable to enumerate"):
                    _read_index_output(".")
        self.assertLess(time.monotonic() - started, 3)


if __name__ == "__main__":
    unittest.main()
