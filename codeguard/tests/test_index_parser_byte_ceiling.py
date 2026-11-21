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


if __name__ == "__main__":
    unittest.main()
