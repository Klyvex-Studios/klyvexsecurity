"""Internal Git-index inventory; excludes symlinks and non-zero conflict stages."""
from __future__ import annotations

import re
from dataclasses import dataclass

from codeguard.core import CodeGuardError, ScanContext, _git

_OID = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


@dataclass(frozen=True)
class IndexBlob:
    path: bytes
    object_id: str


def regular_index_blobs(context: ScanContext, *, staged_only: bool = False) -> tuple[IndexBlob, ...]:
    if context.git_root is None or (staged_only and not context.staged_paths):
        return ()
    selected = ({p.encode("utf-8", "surrogateescape") for p in context.staged_paths}
                if staged_only else None)
    result = _git(context.git_root, "ls-files", "--stage", "-z")
    if result is None or result.returncode != 0:
        raise CodeGuardError("Unable to enumerate local Git-index objects.")
    entries = []
    for record in result.stdout.split(b"\0"):
        if not record:
            continue
        header, separator, path = record.partition(b"\t")
        fields = header.split(b" ")
        if separator != b"\t" or len(fields) != 3:
            raise CodeGuardError("Malformed local Git-index object record.")
        mode, oid, stage = fields
        if not _OID.fullmatch(oid):
            raise CodeGuardError("Malformed local Git-index object identifier.")
        if stage != b"0" or mode not in (b"100644", b"100755"):
            continue
        if selected is None or path in selected:
            entries.append(IndexBlob(path, oid.decode("ascii")))
    return tuple(sorted(entries, key=lambda item: item.path))
