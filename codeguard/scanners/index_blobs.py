"""Internal Git-index inventory; excludes symlinks and non-zero conflict stages."""
from __future__ import annotations

import re
import subprocess
import threading
from dataclasses import dataclass

from codeguard.core import CodeGuardError, GIT_TIMEOUT_SECONDS, ScanContext

_OID = re.compile(rb"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
MAX_INDEX_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_INDEX_RECORDS = 100_000


@dataclass(frozen=True)
class IndexBlob:
    path: bytes
    object_id: str



def _read_index_output(root) -> bytes:
    """Bound the Git-index subprocess output in memory and execution time."""
    try:
        process = subprocess.Popen(
            ["git", "-C", str(root), "ls-files", "--stage", "-z"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise CodeGuardError("Unable to enumerate local Git-index objects.") from exc

    expired = threading.Event()

    def on_timeout():
        if process.poll() is None:
            expired.set()
            try:
                process.kill()
            except OSError:
                pass

    timer = threading.Timer(GIT_TIMEOUT_SECONDS, on_timeout)
    timer.daemon = True
    timer.start()
    try:
        if process.stdout is None:
            raise CodeGuardError("Unable to enumerate local Git-index objects.")
        output = process.stdout.read(MAX_INDEX_OUTPUT_BYTES + 1)
        if len(output) > MAX_INDEX_OUTPUT_BYTES:
            raise CodeGuardError("Git-index inventory exceeds the supported output limit.")
        process.wait()
        if expired.is_set() or process.returncode != 0:
            raise CodeGuardError("Unable to enumerate local Git-index objects.")
        return output
    except OSError as exc:
        raise CodeGuardError("Unable to enumerate local Git-index objects.") from exc
    finally:
        timer.cancel()
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
            process.wait()
        if process.stdout is not None:
            process.stdout.close()


def regular_index_blobs(context: ScanContext, *, staged_only: bool = False) -> tuple[IndexBlob, ...]:
    if context.git_root is None or (staged_only and not context.staged_paths):
        return ()
    selected = ({p.encode("utf-8", "surrogateescape") for p in context.staged_paths}
                if staged_only else None)
    output = _read_index_output(context.git_root)
    # Git ls-files -z emits a terminal NUL for every record. Reject partial
    # or empty records instead of silently returning an incomplete inventory.
    if output and not output.endswith(b"\0"):
        raise CodeGuardError("Malformed local Git-index object record.")
    records = output[:-1].split(b"\0") if output else []
    if any(not record for record in records):
        raise CodeGuardError("Malformed local Git-index object record.")
    entries = []
    record_count = 0
    for record in records:
        record_count += 1
        if record_count > MAX_INDEX_RECORDS:
            raise CodeGuardError("Git-index inventory exceeds the supported record limit.")
        header, separator, path = record.partition(b"\t")
        fields = header.split(b" ")
        if separator != b"\t" or not path or len(fields) != 3:
            raise CodeGuardError("Malformed local Git-index object record.")
        mode, oid, stage = fields
        if not _OID.fullmatch(oid):
            raise CodeGuardError("Malformed local Git-index object identifier.")
        # Valid Git index stages are 0 (normal) and 1-3 (unmerged).
        # A malformed stage must not be silently treated as an unmerged path.
        if stage not in (b"0", b"1", b"2", b"3"):
            raise CodeGuardError("Malformed local Git-index object stage.")
        # Only these canonical Git index modes are valid. Keep symlinks and
        # gitlinks excluded from content scanning, but reject corrupt modes.
        if mode not in (b"100644", b"100755", b"120000", b"160000"):
            raise CodeGuardError("Malformed local Git-index object mode.")
        if stage != b"0" or mode not in (b"100644", b"100755"):
            continue
        if selected is None or path in selected:
            entries.append(IndexBlob(path, oid.decode("ascii")))
    return tuple(sorted(entries, key=lambda item: item.path))
