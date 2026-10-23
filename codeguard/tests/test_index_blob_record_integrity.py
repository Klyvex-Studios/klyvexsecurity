"""Synthetic fail-closed Git-index record framing regression tests."""
from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

from codeguard.core import CodeGuardError, ScanContext
from codeguard.scanners.index_blobs import IndexBlob, regular_index_blobs


class GitIndexRecordIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.context = ScanContext(root=Path("."), git_root=Path("."))
        self.oid = b"a" * 40

    def scan_output(self, payload: bytes):
        with patch(
            "codeguard.scanners.index_blobs._read_index_output",
            return_value=payload,
        ):
            return regular_index_blobs(self.context)

    def record(self, path: bytes, *, mode: bytes = b"100644") -> bytes:
        return mode + b" " + self.oid + b" 0\t" + path + b"\0"

    def test_empty_index_is_valid(self):
        self.assertEqual(self.scan_output(b""), ())

    def test_valid_nul_records_preserve_unusual_paths(self):
        data = self.record(b"z\tline\nfixture.txt") + self.record(b"a.txt")
        self.assertEqual(
            self.scan_output(data),
            (
                IndexBlob(b"a.txt", self.oid.decode("ascii")),
                IndexBlob(b"z\tline\nfixture.txt", self.oid.decode("ascii")),
            ),
        )

    def test_truncated_record_is_rejected(self):
        with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
            self.scan_output(self.record(b"fixture.txt")[:-1])

    def test_empty_nul_records_are_rejected(self):
        valid = self.record(b"fixture.txt")
        for payload in (b"\0", b"\0" + valid, valid + b"\0", valid + b"\0" + valid):
            with self.subTest(payload=repr(payload[:12])):
                with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
                    self.scan_output(payload)

    def test_empty_filename_is_rejected(self):
        with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index"):
            self.scan_output(self.record(b""))

    def test_malformed_error_does_not_echo_path(self):
        marker = b"SYNTHETIC_PRIVATE_FIXTURE.txt"
        payload = self.record(marker) + b"\0"
        with self.assertRaises(CodeGuardError) as caught:
            self.scan_output(payload)
        self.assertNotIn(marker.decode("ascii"), str(caught.exception))

    def test_malformed_stages_fail_closed(self):
        for stage in (b"", b"00", b"4", b"-1", b"X", b" 0"):
            with self.subTest(stage=stage):
                payload = b"100644 " + self.oid + b" " + stage + b"\tfixture.txt\0"
                with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index object stage"):
                    self.scan_output(payload)

    def test_malformed_modes_fail_closed(self):
        for mode in (b"", b"100600", b"100000", b"999999", b"120001"):
            with self.subTest(mode=mode):
                payload = mode + b" " + self.oid + b" 0\\tfixture.txt\0"
                with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index object mode"):
                    self.scan_output(payload)

    def test_valid_nonregular_and_unmerged_records_are_excluded(self):
        records = (
            self.record(b"regular.txt")
            + self.record(b"link.txt", mode=b"120000")
            + self.record(b"submodule", mode=b"160000")
            + b"".join(
                b"100644 " + self.oid + b" " + str(stage).encode("ascii")
                + b"\tconflict.txt\0"
                for stage in (1, 2, 3)
            )
        )
        self.assertEqual(
            self.scan_output(records),
            (IndexBlob(b"regular.txt", self.oid.decode("ascii")),),
        )

    def test_malformed_unselected_record_is_not_silently_ignored(self):
        context = ScanContext(
            root=Path("."), git_root=Path("."), staged_paths=("selected.txt",)
        )
        valid = self.record(b"selected.txt")
        invalid = b"100644 " + self.oid + b" 9\\tunselected.txt\0"
        with patch("codeguard.scanners.index_blobs._read_index_output",
                   return_value=valid + invalid):
            with self.assertRaisesRegex(CodeGuardError, "Malformed local Git-index object stage"):
                regular_index_blobs(context, staged_only=True)

    def test_valid_record_cap_remains_enforced(self):
        with patch("codeguard.scanners.index_blobs.MAX_INDEX_RECORDS", 1):
            with self.assertRaisesRegex(CodeGuardError, "supported record limit"):
                self.scan_output(self.record(b"a.txt") + self.record(b"b.txt"))


if __name__ == "__main__":
    unittest.main()
