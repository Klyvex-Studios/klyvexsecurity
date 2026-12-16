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

    def test_invalid_staged_inventory_containers_fail_before_git_invocation(self):
        # A string is iterable, but its characters are not staged filenames.
        # Mappings and generators must not be accepted as path inventories.
        invalid = ("src/secret.txt", {"src/secret.txt": True},
                   (p for p in ("src/secret.txt",)), 42)
        for staged_paths in invalid:
            with self.subTest(container_type=type(staged_paths).__name__):
                context = SimpleNamespace(git_root=".", staged_paths=staged_paths)
                with patch.object(index_blobs, "_read_index_output") as read:
                    with self.assertRaisesRegex(CodeGuardError, "Invalid local staged Git-index path"):
                        index_blobs.regular_index_blobs(context, staged_only=True)
                    read.assert_not_called()

    def test_supported_staged_inventory_containers_preserve_scan_coverage(self):
        # Fail-closed validation must still scan valid list/set/frozenset inputs.
        oid = b"a" * 40
        record = b"100644 " + oid + b" 0\tsrc/secret.txt\0"
        for factory in (list, tuple, set, frozenset):
            with self.subTest(container=factory.__name__):
                context = SimpleNamespace(
                    git_root=".", staged_paths=factory(("src/secret.txt",))
                )
                with patch.object(index_blobs, "_read_index_output", return_value=record) as read:
                    entries = index_blobs.regular_index_blobs(context, staged_only=True)
                read.assert_called_once_with(".")
                self.assertEqual([entry.path for entry in entries], [b"src/secret.txt"])

    def test_oversized_staged_inventory_fails_before_git_invocation(self):
        # Git-index records are capped at MAX_INDEX_RECORDS; an untrusted
        # staged inventory must not allocate a larger encoded selection.
        paths = ["src/secret.txt"] * (index_blobs.MAX_INDEX_RECORDS + 1)
        context = SimpleNamespace(git_root=".", staged_paths=paths)
        with patch.object(index_blobs, "_read_index_output") as read:
            with self.assertRaisesRegex(CodeGuardError, "Invalid local staged Git-index path"):
                index_blobs.regular_index_blobs(context, staged_only=True)
            read.assert_not_called()

    def test_aggregate_staged_path_bytes_are_bounded_before_git(self):
        # Record-count limits alone cannot constrain an oversized path list.
        # Patch the byte ceiling to keep the failure deterministic and cheap.
        context = SimpleNamespace(
            git_root=".", staged_paths=("src/long-name.txt", "src/another.txt")
        )
        with patch.object(index_blobs, "MAX_INDEX_OUTPUT_BYTES", 24):
            with patch.object(index_blobs, "_read_index_output") as read:
                with self.assertRaisesRegex(CodeGuardError, "Invalid local staged Git-index path"):
                    index_blobs.regular_index_blobs(context, staged_only=True)
                read.assert_not_called()

    def test_single_oversized_staged_path_rejected_before_git(self):
        # A single path exceeding the byte ceiling cannot fit even when all
        # characters are ASCII; no Git subprocess should be started.
        context = SimpleNamespace(git_root=".", staged_paths=("abcdefghij",))
        with patch.object(index_blobs, "MAX_INDEX_OUTPUT_BYTES", 9):
            with patch.object(index_blobs, "_read_index_output") as read:
                with self.assertRaisesRegex(CodeGuardError, "Invalid local staged Git-index path"):
                    index_blobs.regular_index_blobs(context, staged_only=True)
                read.assert_not_called()

    def test_multibyte_staged_path_still_obeys_encoded_byte_ceiling(self):
        # Code-point precheck is only a lower bound; the encoded-byte
        # accounting must still reject multibyte UTF-8 overflows.
        context = SimpleNamespace(git_root=".", staged_paths=("ééé",))
        with patch.object(index_blobs, "MAX_INDEX_OUTPUT_BYTES", 5):
            with patch.object(index_blobs, "_read_index_output") as read:
                with self.assertRaisesRegex(CodeGuardError, "Invalid local staged Git-index path"):
                    index_blobs.regular_index_blobs(context, staged_only=True)
                read.assert_not_called()

    def test_staged_path_bytes_at_ceiling_remain_eligible(self):
        # Exactly the selection byte ceiling is valid. Use an empty Git
        # index to isolate selection validation from the output-size ceiling.
        path = "src/secret.txt"
        context = SimpleNamespace(git_root=".", staged_paths=(path,))
        with patch.object(index_blobs, "MAX_INDEX_OUTPUT_BYTES", len(path.encode())):
            with patch.object(index_blobs, "_read_index_output", return_value=b"") as read:
                self.assertEqual(index_blobs.regular_index_blobs(context, staged_only=True), ())
                read.assert_called_once_with(".")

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
        raw_path = b"src/secret-" + bytes([255]) + b".txt"
        selected_path = raw_path.decode("utf-8", "surrogateescape")
        record = b"100644 " + b"a" * 40 + b" 0" + bytes([9]) + raw_path + bytes([0])
        context = SimpleNamespace(git_root=".", staged_paths=(selected_path,))
        with patch.object(index_blobs, "_read_index_output", return_value=record):
            entries = index_blobs.regular_index_blobs(context, staged_only=True)
        self.assertEqual([entry.path for entry in entries], [raw_path])


if __name__ == "__main__":
    unittest.main()
