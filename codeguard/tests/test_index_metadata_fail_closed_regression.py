"""Fail-closed Git-index metadata regression tests (no Git process required)."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from codeguard.core import CodeGuardError
from codeguard.scanners import index_blobs


OID = b"a" * 40


def record(mode: bytes, stage: bytes, path: bytes = b"secret.env") -> bytes:
    return mode + b" " + OID + b" " + stage + b"\t" + path + b"\0"


class IndexMetadataValidationTests(unittest.TestCase):
    def setUp(self):
        self.context = SimpleNamespace(git_root="/unused", staged_paths=())

    def scan(self, payload):
        with patch.object(index_blobs, "_read_index_output", return_value=payload):
            return index_blobs.regular_index_blobs(self.context)

    def test_invalid_mode_cannot_silently_skip_sensitive_blob(self):
        for mode in (b"100664", b"100600", b"000000", b"100644 "):
            with self.subTest(mode=mode):
                with self.assertRaises(CodeGuardError):
                    self.scan(record(mode, b"0"))

    def test_invalid_stage_cannot_silently_skip_sensitive_blob(self):
        for stage in (b"00", b"4", b"-1", b""):
            with self.subTest(stage=stage):
                with self.assertRaises(CodeGuardError):
                    self.scan(record(b"100644", stage))

    def test_valid_symlink_and_gitlink_are_excluded(self):
        self.assertEqual(self.scan(record(b"120000", b"0")), ())
        self.assertEqual(self.scan(record(b"160000", b"0")), ())

    def test_regular_stage_zero_blob_is_retained(self):
        entries = self.scan(record(b"100644", b"0"))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].path, b"secret.env")
        self.assertEqual(entries[0].object_id, OID.decode("ascii"))


if __name__ == "__main__":
    unittest.main()
