"""Fail-closed regression for unexpected Git cat-file stdout types."""
import traceback
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from codeguard.core import CodeGuardError
from codeguard.scanners.blob_reader import read_index_blob
from codeguard.scanners.index_blobs import IndexBlob


class BlobReaderStreamTypeTests(unittest.TestCase):
    def test_non_bytes_stdout_is_rejected_and_child_cleaned_up(self):
        context = SimpleNamespace(git_root=Path("/synthetic/repository"))
        entry = IndexBlob(path=b"example.txt", object_id="a" * 40)
        for output in ("private stream", None, bytearray(b"data"), 42):
            with self.subTest(output_type=type(output).__name__):
                process = Mock()
                process.poll.return_value = None
                process.stdout.read.return_value = output
                timer = Mock()
                with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), patch(
                    "codeguard.scanners.blob_reader.threading.Timer", return_value=timer
                ):
                    with self.assertRaises(CodeGuardError) as caught:
                        read_index_blob(context, entry)
                self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
                self.assertNotIn("private stream", "".join(traceback.format_exception(caught.exception)))
                timer.cancel.assert_called_once()
                process.kill.assert_called_once()
                process.stdout.close.assert_called_once()


    def test_timer_start_failure_reaps_child_and_closes_pipe(self):
        context = SimpleNamespace(git_root=Path("/synthetic/repository"))
        entry = IndexBlob(path=b"example.txt", object_id="a" * 40)
        process = Mock()
        timer = Mock()
        timer.start.side_effect = RuntimeError("private timer failure")
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), patch(
            "codeguard.scanners.blob_reader.threading.Timer", return_value=timer
        ):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(context, entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("private timer failure", "".join(traceback.format_exception(caught.exception)))
        timer.cancel.assert_called_once()
        process.kill.assert_called_once()
        process.wait.assert_called_once_with(timeout=1)
        process.stdout.close.assert_called_once()
        process.stdout.read.assert_not_called()

    def test_stdout_read_failure_is_sanitized_and_cleaned_up(self):
        context = SimpleNamespace(git_root=Path("/synthetic/repository"))
        entry = IndexBlob(path=b"example.txt", object_id="a" * 40)
        process = Mock()
        process.stdout.read.side_effect = RuntimeError("private stream failure")
        timer = Mock()
        with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), patch(
            "codeguard.scanners.blob_reader.threading.Timer", return_value=timer
        ):
            with self.assertRaises(CodeGuardError) as caught:
                read_index_blob(context, entry)
        self.assertEqual(str(caught.exception), "Unable to read local Git-index blob.")
        self.assertNotIn("private stream failure", "".join(traceback.format_exception(caught.exception)))
        timer.cancel.assert_called_once()
        process.kill.assert_called_once()
        process.wait.assert_called_once_with(timeout=1)
        process.stdout.close.assert_called_once()

    def test_subclass_and_oversized_chunk_fail_closed(self):
        class SpoofedBytes(bytes):
            pass

        context = SimpleNamespace(git_root=Path("/synthetic/repository"))
        entry = IndexBlob(path=b"example.txt", object_id="a" * 40)
        # A stream must never return more than the requested chunk, even
        # when the total blob cap would not otherwise be exceeded.
        for output in (SpoofedBytes(b"ok"), b"x" * 65537):
            with self.subTest(output_type=type(output).__name__, length=len(output)):
                process = Mock()
                process.stdout.read.return_value = output
                timer = Mock()
                with patch("codeguard.scanners.blob_reader.subprocess.Popen", return_value=process), patch(
                    "codeguard.scanners.blob_reader.threading.Timer", return_value=timer
                ):
                    with self.assertRaisesRegex(CodeGuardError, "Unable to read local Git-index blob"):
                        read_index_blob(context, entry)
                timer.cancel.assert_called_once()
                process.kill.assert_called_once()
                process.stdout.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
