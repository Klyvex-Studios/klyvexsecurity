"""Parser-boundary regression for substituted oversized Git-index readers."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from codeguard.core import CodeGuardError
from codeguard.scanners import index_blobs


class IndexParserByteLimitTests(unittest.TestCase):
    def test_oversized_reader_result_fails_closed(self):
        context = SimpleNamespace(git_root=".", staged_paths=())
        oversized = b"x" * (index_blobs.MAX_INDEX_OUTPUT_BYTES + 1)
        with patch.object(index_blobs, "_read_index_output", return_value=oversized):
            with self.assertRaises(CodeGuardError) as error:
                index_blobs.regular_index_blobs(context)
        self.assertIn("output limit", str(error.exception))

    def test_empty_reader_result_is_accepted(self):
        context = SimpleNamespace(git_root=".", staged_paths=())
        with patch.object(index_blobs, "_read_index_output", return_value=b""):
            self.assertEqual(index_blobs.regular_index_blobs(context), ())

    def test_non_bytes_reader_results_fail_closed(self):
        context = SimpleNamespace(git_root=".", staged_paths=())
        for invalid in (None, "", bytearray(), memoryview(b""), 0):
            with self.subTest(reader_type=type(invalid).__name__):
                with patch.object(index_blobs, "_read_index_output", return_value=invalid):
                    with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                        index_blobs.regular_index_blobs(context)

    def test_bytes_subclass_reader_result_fails_closed(self):
        class SpoofedBytes(bytes):
            pass

        context = SimpleNamespace(git_root=".", staged_paths=())
        with patch.object(index_blobs, "_read_index_output", return_value=SpoofedBytes(b"")):
            with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                index_blobs.regular_index_blobs(context)

    def test_exact_byte_limit_does_not_trigger_output_limit(self):
        context = SimpleNamespace(git_root=".", staged_paths=())
        # A full-size but malformed stream must be rejected by framing,
        # not by an off-by-one byte-ceiling check.
        boundary = b"x" * index_blobs.MAX_INDEX_OUTPUT_BYTES
        with patch.object(index_blobs, "_read_index_output", return_value=boundary):
            with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                index_blobs.regular_index_blobs(context)

    def test_record_count_ceiling_rejects_tiny_record_amplification(self):
        context = SimpleNamespace(git_root=".", staged_paths=())
        # Each record is individually malformed, but the aggregate record
        # ceiling must reject amplification before split() allocates objects.
        many_records = b"x\0" * (index_blobs.MAX_INDEX_RECORDS + 1)
        self.assertLess(len(many_records), index_blobs.MAX_INDEX_OUTPUT_BYTES)
        with patch.object(index_blobs, "_read_index_output", return_value=many_records):
            with self.assertRaisesRegex(CodeGuardError, "record limit"):
                index_blobs.regular_index_blobs(context)

    def test_exact_record_count_uses_framing_validation(self):
        context = SimpleNamespace(git_root=".", staged_paths=())
        boundary = b"x\0" * index_blobs.MAX_INDEX_RECORDS
        with patch.object(index_blobs, "_read_index_output", return_value=boundary):
            with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                index_blobs.regular_index_blobs(context)


if __name__ == "__main__":
    unittest.main()
