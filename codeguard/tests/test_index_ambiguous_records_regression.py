"""Reject ambiguous Git-index entries rather than silently omitting a secret."""
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from codeguard.core import CodeGuardError
from codeguard.scanners import index_blobs

OID_A = b"a" * 40
OID_B = b"b" * 40


def record(oid, stage, path=b"secret.env"):
    return b"100644 " + oid + b" " + stage + b"\t" + path + b"\0"


class AmbiguousIndexRecordsRegression(unittest.TestCase):
    def test_ambiguous_or_empty_paths_fail_closed(self):
        cases = {
            "duplicate-stage-zero": record(OID_A, b"0") + record(OID_B, b"0"),
            "resolved-then-conflict": record(OID_A, b"0") + record(OID_B, b"2"),
            "conflict-then-resolved": record(OID_A, b"2") + record(OID_B, b"0"),
            "duplicate-conflict-stage": record(OID_A, b"2") + record(OID_B, b"2"),
            "empty-path": record(OID_A, b"0", b""),
        }
        context = SimpleNamespace(git_root=".", staged_paths=())
        for name, stream in cases.items():
            with self.subTest(name=name), patch.object(
                index_blobs, "_read_index_output", return_value=stream
            ):
                with self.assertRaises(CodeGuardError):
                    index_blobs.regular_index_blobs(context)


if __name__ == "__main__":
    unittest.main()
