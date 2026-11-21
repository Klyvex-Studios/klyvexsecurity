"""Fail-closed regression coverage for ambiguous Git index records.

These cases must never silently select one object ID and omit another.
"""
from unittest.mock import patch

import pytest

from codeguard.core import CodeGuardError, ScanContext
from codeguard.scanners import index_blobs


OID_A = b"a" * 40
OID_B = b"b" * 40


def _record(oid: bytes, stage: bytes, path: bytes = b"secret.env") -> bytes:
    return b"100644 " + oid + b" " + stage + b"\t" + path + b"\0"


@pytest.mark.parametrize(
    "stream",
    [
        _record(OID_A, b"0") + _record(OID_B, b"0"),
        _record(OID_A, b"0") + _record(OID_B, b"2"),
        _record(OID_A, b"2") + _record(OID_B, b"0"),
        _record(OID_A, b"2") + _record(OID_B, b"2"),
        _record(OID_A, b"0", b""),
    ],
    ids=["duplicate-stage-zero", "resolved-then-conflict",
         "conflict-then-resolved", "duplicate-conflict-stage", "empty-path"],
)
def test_ambiguous_index_records_fail_closed(stream):
    # Use a real context with a Git root, but never launch Git: the inventory
    # is injected at the scanner boundary to isolate parser behavior.
    from pathlib import Path
    context = ScanContext(git_root=Path("."))
    with patch.object(index_blobs, "_read_index_output", return_value=stream):
        with pytest.raises(CodeGuardError):
            index_blobs.regular_index_blobs(context)
