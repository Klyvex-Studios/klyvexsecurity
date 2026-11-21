"""Regression: Git blob reads must not reset their shared deadline at wait()."""
import io
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError, ScanContext
from codeguard.scanners.blob_reader import read_index_blob
from codeguard.scanners.index_blobs import IndexBlob


class BlobDeadlineTests(unittest.TestCase):
    def test_exhausted_deadline_after_eof_never_waits_with_new_budget(self):
        proc = Mock()
        proc.stdout = io.BytesIO(b"safe")
        proc.returncode = 0
        context = ScanContext(root=Path("."), git_root=Path("."))
        entry = IndexBlob(b"fixture", "a" * 40)
        # First call establishes deadline; next checks allow the read;
        # final clock reading expires the deadline before process.wait.
        ticks = iter([100.0, 100.0, 100.0, 100.0, 100.0, 1000.0])
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
             patch("codeguard.scanners.blob_reader.time.monotonic", side_effect=ticks), \
             patch("codeguard.scanners.blob_reader.threading.Timer") as timer:
            with self.assertRaises(CodeGuardError):
                read_index_blob(context, entry, max_bytes=8)
        # The only wait is bounded cleanup; no fresh normal-operation wait.
        self.assertEqual(proc.wait.call_count, 1)
        self.assertTrue(proc.stdout.closed)
        proc.kill.assert_called()
        timer.return_value.cancel.assert_called()
