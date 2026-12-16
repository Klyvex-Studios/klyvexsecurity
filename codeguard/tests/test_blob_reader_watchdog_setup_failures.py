"""Failure injection: watchdog setup and clock failures must reap spawned Git."""
import io
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError, ScanContext
from codeguard.scanners.blob_reader import read_index_blob
from codeguard.scanners.index_blobs import IndexBlob


class WatchdogSetupFailureTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))
        self.entry = IndexBlob(b"fixture", "a" * 40)

    def assert_cleanup_on_failure(self, target, failure):
        process = Mock()
        process.pid = 0  # Avoid signaling a real process group.
        process.stdout = io.BytesIO(b"secret synthetic marker")
        with (
            patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process),
            patch(target, side_effect=failure),
        ):
            with self.assertRaises(CodeGuardError) as raised:
                read_index_blob(self.context, self.entry)
        self.assertEqual(str(raised.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("secret synthetic marker", str(raised.exception))
        process.kill.assert_called()
        process.wait.assert_called()
        self.assertTrue(process.stdout.closed)

    def test_timer_constructor_failure_reaps_child(self):
        self.assert_cleanup_on_failure(
            "codeguard.scanners.blob_reader.threading.Timer",
            RuntimeError("secret synthetic marker"),
        )

    def test_monotonic_clock_failure_reaps_child(self):
        self.assert_cleanup_on_failure(
            "codeguard.scanners.blob_reader.time.monotonic",
            OSError("secret synthetic marker"),
        )


if __name__ == "__main__":
    unittest.main()
