"""Regression: chunked Git blob stdout must not truncate security scans."""
import io
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from codeguard.core import ScanContext
from codeguard.scanners.blob_reader import read_index_blob
from codeguard.scanners.index_blobs import IndexBlob


class ShortReadStream(io.BytesIO):
    def read(self, size=-1):
        return super().read(min(size, 2) if size >= 0 else 2)


class ChunkedBlobTests(unittest.TestCase):
    def test_short_reads_are_not_treated_as_eof(self):
        proc = Mock()
        proc.stdout = ShortReadStream(b"abcdef")
        proc.returncode = 0
        proc.poll.return_value = 0
        proc.wait.return_value = 0
        context = ScanContext(root=Path("."), git_root=Path("."))
        entry = IndexBlob(b"fixture", "a" * 40)
        with patch("codeguard.scanners.blob_reader.os.name", "nt"), \
             patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            result = read_index_blob(context, entry, max_bytes=6)
        self.assertEqual((result.status, result.content), ("read", b"abcdef"))
        self.assertTrue(proc.stdout.closed)

    def test_short_reads_crossing_limit_are_oversize(self):
        proc = Mock()
        proc.stdout = ShortReadStream(b"abcdef")
        proc.returncode = 0
        proc.poll.return_value = 0
        proc.wait.return_value = 0
        context = ScanContext(root=Path("."), git_root=Path("."))
        entry = IndexBlob(b"fixture", "a" * 40)
        with patch("codeguard.scanners.blob_reader.os.name", "nt"), \
             patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc):
            result = read_index_blob(context, entry, max_bytes=4)
        self.assertEqual((result.status, result.content), ("oversize", None))
        self.assertTrue(proc.stdout.closed)
