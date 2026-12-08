"""Boundary regression for bounded Git-index blob reads.

A full-size object is readable, but one additional byte must be classified as
oversize even when the stream returns short chunks.
"""
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from codeguard.core import ScanContext
from codeguard.scanners.blob_reader import read_index_blob
from codeguard.scanners.index_blobs import IndexBlob


class ShortStream:
    def __init__(self, data):
        self.data = data
        self.offset = 0
        self.closed = False

    def read(self, size):
        assert size > 0
        if self.offset >= len(self.data):
            return b""
        end = min(self.offset + 1, len(self.data), self.offset + size)
        result = self.data[self.offset:end]
        self.offset = end
        return result

    def close(self):
        self.closed = True


class BlobSizeBoundaryTests(unittest.TestCase):
    def test_exact_cap_and_first_excess_byte(self):
        context = ScanContext(root=Path("."), git_root=Path("."))
        entry = IndexBlob(b"fixture", "a" * 40)
        for data, expected_status, expected_content in (
            (b"ABCD", "read", b"ABCD"),
            (b"ABCDE", "oversize", None),
        ):
            with self.subTest(size=len(data)):
                stream = ShortStream(data)
                proc = Mock()
                proc.stdout = stream
                proc.returncode = 0
                proc.poll.return_value = 0
                with patch("codeguard.scanners.blob_reader.os.name", "nt"), \
                     patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=proc), \
                     patch("codeguard.scanners.blob_reader.threading.Timer") as timer:
                    result = read_index_blob(context, entry, max_bytes=4)
                self.assertEqual(result.status, expected_status)
                self.assertEqual(result.content, expected_content)
                self.assertTrue(stream.closed)
                proc.kill.assert_called()
                proc.wait.assert_called()
                timer.return_value.cancel.assert_called()
