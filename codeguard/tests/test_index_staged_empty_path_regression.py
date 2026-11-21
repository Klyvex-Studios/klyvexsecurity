"""Reject invalid staged-path adapters before consulting the Git index."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from codeguard.core import CodeGuardError
from codeguard.scanners import index_blobs


class StagedPathValidationTests(unittest.TestCase):
    def test_empty_staged_path_fails_closed_without_reading_index(self):
        context = SimpleNamespace(git_root=".", staged_paths=("",))
        with patch.object(index_blobs, "_read_index_output") as read:
            with self.assertRaisesRegex(CodeGuardError, "Invalid local staged Git-index path"):
                index_blobs.regular_index_blobs(context, staged_only=True)
            read.assert_not_called()

    def test_nul_staged_path_fails_closed_without_reading_index(self):
        context = SimpleNamespace(git_root=".", staged_paths=("src/secret\0.txt",))
        with patch.object(index_blobs, "_read_index_output") as read:
            with self.assertRaises(CodeGuardError):
                index_blobs.regular_index_blobs(context, staged_only=True)
            read.assert_not_called()

    def test_missing_staged_inventory_fails_before_git_invocation(self):
        context = SimpleNamespace(git_root=".", staged_paths=None)
        with patch.object(index_blobs, "_read_index_output") as read:
            with self.assertRaisesRegex(CodeGuardError, "Invalid local staged Git-index path"):
                index_blobs.regular_index_blobs(context, staged_only=True)
            read.assert_not_called()

    def test_string_subclass_cannot_override_encoded_selection(self):
        class ForgedPath(str):
            def encode(self, *args, **kwargs):
                return b"other/path.txt"

        context = SimpleNamespace(git_root=".", staged_paths=(ForgedPath("src/secret.txt"),))
        with patch.object(index_blobs, "_read_index_output") as read:
            with self.assertRaisesRegex(CodeGuardError, "Invalid local staged Git-index path"):
                index_blobs.regular_index_blobs(context, staged_only=True)
            read.assert_not_called()

    def test_empty_staged_selection_is_valid_without_git_invocation(self):
        context = SimpleNamespace(git_root=".", staged_paths=())
        with patch.object(index_blobs, "_read_index_output") as read:
            self.assertEqual(index_blobs.regular_index_blobs(context, staged_only=True), ())
            read.assert_not_called()

    def test_valid_staged_path_matches_index_record(self):
        oid = b"a" * 40
        record = b"100644 " + oid + b" 0\tsrc/secret.txt\0"
        context = SimpleNamespace(git_root=".", staged_paths=("src/secret.txt",))
        with patch.object(index_blobs, "_read_index_output", return_value=record):
            entries = index_blobs.regular_index_blobs(context, staged_only=True)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].path, b"src/secret.txt")

    def test_non_utf8_git_path_round_trips_through_surrogateescape(self):
        # Git permits raw non-UTF8 path bytes. Staged selection must not
        # silently omit a sensitive file when its decoded path has surrogates.
        raw_path = b"src/secret-\\xff.txt".replace(b"\\xff", bytes([255]))
        selected_path = raw_path.decode("utf-8", "surrogateescape")
        record = b"100644 " + b"a" * 40 + b" 0\\t" + raw_path + b"\\0"
        context = SimpleNamespace(git_root=".", staged_paths=(selected_path,))
        with patch.object(index_blobs, "_read_index_output", return_value=record):
            entries = index_blobs.regular_index_blobs(context, staged_only=True)
        self.assertEqual([entry.path for entry in entries], [raw_path])


if __name__ == "__main__":
    unittest.main()
