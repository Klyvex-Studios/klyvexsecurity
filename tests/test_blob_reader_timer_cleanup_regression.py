"""Regression: timer cancellation failures must not strand Git children."""
import io
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from codeguard.scanners import blob_reader


class FakeEntry:
    object_id = "a" * 40


class FakeProcess:
    def __init__(self):
        self.stdout = io.BytesIO(b"x" * 5)
        self.returncode = None
        self.killed = False
        self.waited = False

    def poll(self):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        self.waited = True
        self.returncode = self.returncode if self.returncode is not None else 0
        return self.returncode


class BrokenCancelTimer:
    def __init__(self, *args, **kwargs):
        self.daemon = False

    def start(self):
        pass

    def cancel(self):
        raise RuntimeError("injected cancellation failure")


class TimerCleanupTests(unittest.TestCase):
    def test_cancel_failure_does_not_skip_cleanup_on_oversize(self):
        process = FakeProcess()
        with patch.object(blob_reader, "IndexBlob", FakeEntry), \
             patch.object(blob_reader.subprocess, "Popen", return_value=process), \
             patch.object(blob_reader.threading, "Timer", BrokenCancelTimer):
            result = blob_reader.read_index_blob(
                SimpleNamespace(git_root=Path(".")), FakeEntry(), max_bytes=4
            )
        self.assertEqual(result.status, "oversize")
        self.assertTrue(process.killed)
        self.assertTrue(process.waited)
        self.assertTrue(process.stdout.closed)


if __name__ == "__main__":
    unittest.main()
