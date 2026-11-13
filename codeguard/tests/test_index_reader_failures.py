"""Synthetic error-path regression tests for the bounded Git-index reader."""
import io
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError, ScanContext
from codeguard.scanners.index_blobs import _read_index_output, regular_index_blobs


def fake_process(data=b"", *, returncode=0, running=False):
    proc = Mock()
    proc.stdout = io.BytesIO(data)
    proc.returncode = returncode
    proc.poll.return_value = None if running else returncode
    proc.wait.return_value = returncode
    return proc


class IndexReaderFailureTests(unittest.TestCase):
    def test_unavailable_git_is_sanitized(self):
        with patch("codeguard.scanners.index_blobs.subprocess.Popen",
                   side_effect=OSError("synthetic-private-diagnostic")):
            with self.assertRaisesRegex(CodeGuardError, "Unable to enumerate") as caught:
                _read_index_output(".")
        self.assertNotIn("synthetic-private-diagnostic", str(caught.exception))

    def test_nonzero_exit_is_sanitized(self):
        proc = fake_process(b"synthetic-private-diagnostic", returncode=2)
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
            with self.assertRaisesRegex(CodeGuardError, "Unable to enumerate") as caught:
                _read_index_output(".")
        self.assertNotIn("synthetic-private-diagnostic", str(caught.exception))
        self.assertTrue(proc.stdout.closed)

    def test_exact_output_limit_is_accepted(self):
        proc = fake_process(b"abc")
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
            with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", 3):
                self.assertEqual(_read_index_output("."), b"abc")
        self.assertTrue(proc.stdout.closed)

    def test_output_over_limit_fails_closed_and_cleans_up(self):
        proc = fake_process(b"synthetic-private-diagnostic", running=True)
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
            with patch("codeguard.scanners.index_blobs.MAX_INDEX_OUTPUT_BYTES", 2):
                with self.assertRaisesRegex(CodeGuardError, "supported output limit") as caught:
                    _read_index_output(".")
        self.assertNotIn("synthetic-private-diagnostic", str(caught.exception))
        proc.kill.assert_called()
        self.assertTrue(proc.stdout.closed)

    def test_missing_stdout_is_sanitized_and_process_is_reaped(self):
        proc = fake_process(running=True)
        proc.stdout = None
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
            with self.assertRaisesRegex(CodeGuardError, "Unable to enumerate"):
                _read_index_output(".")
        proc.kill.assert_called()
        proc.wait.assert_called()

    def test_read_failure_is_sanitized(self):
        proc = fake_process(running=True)
        proc.stdout = Mock()
        proc.stdout.read.side_effect = OSError("synthetic-private-diagnostic")
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
            with self.assertRaisesRegex(CodeGuardError, "Unable to enumerate") as caught:
                _read_index_output(".")
        self.assertNotIn("synthetic-private-diagnostic", str(caught.exception))
        proc.stdout.close.assert_called()

    def test_wait_timeout_fails_closed_and_reaps_child(self):
        import subprocess
        proc = fake_process(b"safe", running=True)
        proc.wait.side_effect = [subprocess.TimeoutExpired("git", 1), 0]
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
            with self.assertRaisesRegex(CodeGuardError, "Unable to enumerate"):
                _read_index_output(".")
        proc.kill.assert_called_once()
        self.assertEqual(proc.wait.call_count, 2)
        self.assertTrue(all("timeout" in call.kwargs for call in proc.wait.call_args_list))
        self.assertTrue(proc.stdout.closed)

    def test_failed_kill_does_not_trigger_unbounded_wait(self):
        import subprocess
        proc = fake_process(b"safe", running=True)
        proc.wait.side_effect = [subprocess.TimeoutExpired("git", 1),
                                 subprocess.TimeoutExpired("git", 1)]
        proc.kill.side_effect = OSError("synthetic-private-diagnostic")
        with patch("codeguard.scanners.index_blobs.subprocess.Popen", return_value=proc):
            with self.assertRaisesRegex(CodeGuardError, "Unable to enumerate") as caught:
                _read_index_output(".")
        self.assertNotIn("synthetic-private-diagnostic", str(caught.exception))
        self.assertEqual(proc.wait.call_count, 2)
        self.assertTrue(proc.stdout.closed)

    def test_malformed_record_does_not_echo_input(self):
        context = ScanContext(root=Path("."), git_root=Path("."))
        with patch("codeguard.scanners.index_blobs._read_index_output",
                   return_value=b"synthetic-private-diagnostic\0"):
            with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index") as caught:
                regular_index_blobs(context)
        self.assertNotIn("synthetic-private-diagnostic", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
