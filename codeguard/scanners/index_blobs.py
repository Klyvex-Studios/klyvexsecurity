"""Internal Git-index inventory; excludes symlinks and non-zero conflict stages."""
from __future__ import annotations

import re
from dataclasses import dataclass

from codeguard.core import CodeGuardError, ScanContext, _git

_OID = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
MAX_INDEX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_INDEX_RECORDS = 100_000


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
    # Fail closed rather than silently returning incomplete inventory coverage.
    # The shared Git runner still buffers output; this bounds subsequent parsing.
    if len(result.stdout) > MAX_INDEX_OUTPUT_BYTES:
        raise CodeGuardError("Git-index inventory exceeds the supported output limit.")
    # Git's -z format must terminate each record with NUL. Silently accepting
    # truncation or empty interior entries could falsely omit sensitive files.
    if result.stdout and not result.stdout.endswith(b"\0"):
        raise CodeGuardError("Malformed local Git-index object stream.")
    records = result.stdout.split(b"\0")[:-1] if result.stdout else []
    if any(not record for record in records):
        raise CodeGuardError("Malformed local Git-index object stream.")
    entries = []
    record_count = 0
    for record in records:
        record_count += 1
        if record_count > MAX_INDEX_RECORDS:
            raise CodeGuardError("Git-index inventory exceeds the supported record limit.")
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
