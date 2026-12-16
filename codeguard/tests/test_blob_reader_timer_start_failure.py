"""Regression: watchdog startup failure must not strand a Git blob reader."""
import io
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError, ScanContext
from codeguard.scanners.blob_reader import read_index_blob
from codeguard.scanners.index_blobs import IndexBlob


class WatchdogStartFailureTests(unittest.TestCase):
    def test_timer_start_failure_reaps_child_and_closes_pipe(self):
        process = Mock()
        process.stdout = io.BytesIO(b"private blob")
        process.pid = 0  # Never signal an actual process group in this test.
        timer = Mock()
        timer.start.side_effect = RuntimeError("synthetic timer failure")
        context = ScanContext(root=Path("."), git_root=Path("."))
        entry = IndexBlob(b"fixture", "a" * 40)

        with (
            patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process),
            patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer),
        ):
            with self.assertRaisesRegex(CodeGuardError, "Unable to read local Git-index blob"):
                read_index_blob(context, entry)

        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called()
        self.assertTrue(process.stdout.closed)


if __name__ == "__main__":
    unittest.main()
