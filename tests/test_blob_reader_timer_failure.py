import unittest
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

        context = ScanContext(git_root="/tmp/repo")
        entry = IndexBlob(path="tracked.txt", object_id="0" * 40, mode=0o100644)

        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), \
             patch("codeguard.scanners.blob_reader.threading.Timer", return_value=timer), \
             patch("codeguard.scanners.blob_reader.os.killpg"):
            with self.assertRaises(CodeGuardError):
                read_index_blob(context, entry)

        timer.cancel.assert_called_once()
        process.kill.assert_called()
        process.wait.assert_called()
        process.stdout.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
