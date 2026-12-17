# SPDX-License-Identifier: MPL-2.0
"""Internal Git-index inventory; excludes symlinks and non-zero conflict stages."""
from __future__ import annotations

import os
import re
import signal
import subprocess
import threading
import time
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
    # A malformed byte ceiling must never reach read(-1), which would turn
    # a bounded Git pipe read into an unbounded read. Fail before spawning.
    if type(MAX_INDEX_OUTPUT_BYTES) is not int or MAX_INDEX_OUTPUT_BYTES < 0:
        raise CodeGuardError("Unable to enumerate local Git-index objects.")

    # Initialize bookkeeping before spawning Git: Event construction can fail,
    # and a post-spawn failure here would otherwise leak the child process.
    try:
        finished = threading.Event()
        output_or_error = []
        reader_started = False
        reader_completed = False
    except (AttributeError, OSError, ValueError, TypeError, RuntimeError,
            subprocess.SubprocessError):
        raise CodeGuardError("Unable to enumerate local Git-index objects.") from None

    try:
        process = subprocess.Popen(
            ["git", "-C", str(root), "ls-files", "--stage", "-z"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            # Do not let Git-index inventory children retain unrelated
            # descriptors across platforms; this keeps the bounded pipe and
            # cleanup lifecycle owned by this scanner.
            close_fds=True,
            start_new_session=(os.name == "posix"),
        )
    except (OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
        # Invalid subprocess arguments or launcher state must not expose
        # local paths or runtime details in diagnostic tracebacks.
        raise CodeGuardError("Unable to enumerate local Git-index objects.") from None

    # One monotonic deadline covers both stdout reading and child exit.
    # A descendant can inherit stdout after Git exits: never block indefinitely.
    def terminate():
        # A damaged Popen adapter may raise while exposing pid. Cleanup must
        # remain best-effort and never mask the original sanitized failure.
        try:
            child_pid = process.pid
        except (AttributeError, OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError):
            child_pid = None
        if os.name == "posix" and type(child_pid) is int and child_pid > 0:
            try:
                os.killpg(child_pid, signal.SIGKILL)
            except (OSError, ValueError, RuntimeError, TypeError):
                # Broken process-group APIs must not override a sanitized
                # reader failure or prevent direct-child cleanup.
                pass
        try:
            running = process.poll() is None
        except (OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError):
            # A broken poll() must not mask the original scanner error.
            # Assume the child may still be running and attempt termination.
            running = True
        if running:
            try:
                process.kill()
            except (OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError):
                pass

    def read_output():
        nonlocal reader_completed
        try:
            if process.stdout is None:
                raise OSError("Missing subprocess stdout")
            # Buffered and synthetic streams may return short reads before EOF.
            # Continue until EOF, while retaining the original byte ceiling.
            chunks = []
            total = 0
            while True:
                requested = min(65536, MAX_INDEX_OUTPUT_BYTES + 1 - total)
                chunk = process.stdout.read(requested)
                # A broken stream adapter must not bypass the requested read
                # bound or inject an oversized chunk into the accumulator.
                if type(chunk) is not bytes or len(chunk) > requested:
                    raise TypeError("Invalid Git-index stream chunk")
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > MAX_INDEX_OUTPUT_BYTES:
                    break
            output_or_error.append(b"".join(chunks))
        except (AttributeError, OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError) as exc:
            # Synthetic streams and broken file objects may raise state/type
            # errors; capture them instead of emitting an uncaught thread traceback.
            output_or_error.append(exc)
        finally:
            # Record completion independently of a potentially broken Event.set().
            # This lets cleanup close the pipe even if signaling fails.
            reader_completed = True
            # A damaged synchronization primitive must not emit an unhandled
            # reader-thread traceback containing local implementation details.
            # The main thread's monotonic deadline still bounds the wait.
            try:
                finished.set()
            except (AttributeError, OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError):
                pass

    try:
        # Clock failures after Popen must enter the same subprocess cleanup path.
        deadline = time.monotonic() + GIT_TIMEOUT_SECONDS
        # Thread startup can fail after Popen; keep it inside cleanup scope.
        reader = threading.Thread(target=read_output, daemon=True)
        # Thread.start() can raise after the worker was scheduled. Treat the
        # pipe as reader-owned until completion is proven, even on failure.
        reader_started = True
        try:
            reader.start()
        except (AttributeError, RuntimeError, OSError, ValueError, TypeError, subprocess.SubprocessError):
            try:
                if not reader.is_alive():
                    reader_started = False
            except (AttributeError, RuntimeError, OSError, ValueError, TypeError):
                pass  # Unknown worker state: do not close a possibly live pipe.
            raise
        # A defective Event adapter can raise while waiting; fail closed and
        # let the protected finally block terminate and reap the Git child.
        try:
            signaled = finished.wait(max(0.0, deadline - time.monotonic()))
        except (AttributeError, OSError, ValueError, RuntimeError, TypeError):
            raise CodeGuardError("Unable to enumerate local Git-index objects.") from None
        if not signaled:
            raise CodeGuardError("Unable to enumerate local Git-index objects.")
        # An Event can be spuriously signaled or replaced by a broken adapter.
        # Only the reader itself may authorize consumption of its output.
        if not reader_completed:
            raise CodeGuardError("Unable to enumerate local Git-index objects.")
        if not output_or_error or isinstance(output_or_error[0], Exception):
            raise CodeGuardError("Unable to enumerate local Git-index objects.")
        output = output_or_error[0]
        # A pipe must yield bytes. Fail closed on an unexpected stream type
        # before length checks or downstream binary Git-index parsing.
        if type(output) is not bytes:
            raise CodeGuardError("Unable to enumerate local Git-index objects.")
        if len(output) > MAX_INDEX_OUTPUT_BYTES:
            raise CodeGuardError("Git-index inventory exceeds the supported output limit.")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CodeGuardError("Unable to enumerate local Git-index objects.")
        # Broken subprocess adapters must not leak returncode accessor details.
        try:
            child_returncode = process.returncode
        except (AttributeError, OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
            raise CodeGuardError("Unable to enumerate local Git-index objects.") from None
        # A freshly spawned POSIX child must remain unreaped until waitid()
        # observes its exit. A synthetic pre-populated returncode must not
        # bypass PID/status validation and authorize unverified Git output.
        if os.name == "posix" and child_returncode is not None:
            raise CodeGuardError("Unable to enumerate local Git-index objects.")
        if os.name == "posix":
            # Reject invalid or synthetic PIDs before waitid(P_PID, ...).
            # In particular bool is an int subclass, but True means PID 1.
            # Never inspect a different child if the process handle is corrupt.
            try:
                child_pid = process.pid
            except (AttributeError, OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError):
                raise CodeGuardError("Unable to enumerate local Git-index objects.") from None
            if type(child_pid) is not int or child_pid <= 0:
                raise CodeGuardError("Unable to enumerate local Git-index objects.")
            # Do not reap the session/group leader before the finally block
            # signals its isolated process group. Otherwise the PGID can be
            # recycled and killpg() may target an unrelated process group.
            # WNOWAIT observes exit status while keeping the child waitable.
            if not all(hasattr(os, attr) for attr in
                       ("waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT", "CLD_EXITED")):
                raise CodeGuardError("Unable to enumerate local Git-index objects.")
            while True:
                try:
                    result = os.waitid(
                        os.P_PID, child_pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
                    )
                except (OSError, ChildProcessError, ValueError, TypeError,
                        RuntimeError, subprocess.SubprocessError):
                    # Malformed waitid adapters must fail closed without leaking
                    # implementation details or bypassing subprocess cleanup.
                    raise CodeGuardError("Unable to enumerate local Git-index objects.") from None
                if result is not None:
                    # Malformed or partial waitid results must fail closed.
                    # Do not leak an AttributeError from an unexpected OS adapter.
                    try:
                        reported_pid = getattr(result, "si_pid", None)
                        reported_code = getattr(result, "si_code", None)
                        reported_status = getattr(result, "si_status", None)
                        # bool compares equal to 0/1, and float 0.0 compares
                        # equal to 0. Only native integer wait status fields
                        # can authorize a successful Git-index inventory.
                        exited_normally = (type(reported_pid) is int
                                           and reported_pid == child_pid
                                           and type(reported_code) is int
                                           and reported_code == os.CLD_EXITED
                                           and type(reported_status) is int
                                           and reported_status == 0)
                    except (AttributeError, OSError, ValueError, TypeError, RuntimeError):
                        # A malformed OS adapter must not leak attribute-access
                        # diagnostics or authorize a successful index scan.
                        exited_normally = False
                    if not exited_normally:
                        raise CodeGuardError("Unable to enumerate local Git-index objects.")
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CodeGuardError("Unable to enumerate local Git-index objects.")
                time.sleep(min(0.01, remaining))
        else:
            # Windows and synthetic test doubles have no POSIX process group.
            try:
                process.wait(timeout=remaining)
            except (subprocess.TimeoutExpired, AttributeError, OSError,
                    ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
                # A malformed process adapter must not expose its internals
                # or skip the finally block's child and pipe cleanup.
                raise CodeGuardError("Unable to enumerate local Git-index objects.") from None
            try:
                child_returncode = process.returncode
            except (AttributeError, OSError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
                raise CodeGuardError("Unable to enumerate local Git-index objects.") from None
            # A malformed Popen adapter must not turn False or 0.0 into
            # successful exit evidence through Python's numeric equality.
            if type(child_returncode) is not int or child_returncode != 0:
                raise CodeGuardError("Unable to enumerate local Git-index objects.")
        return output
    except (AttributeError, RuntimeError, OSError, ValueError, TypeError, subprocess.SubprocessError):
        # Thread startup or process APIs can raise argument/state errors;
        # suppress exception chaining to avoid leaking local OS details in
        # traceback output while the finally block terminates the Git child.
        raise CodeGuardError("Unable to enumerate local Git-index objects.") from None
    finally:
        # Always terminate the isolated process group, including pipe-holding
        # descendants, without an unbounded wait or a blocking close().
        # Even a successful direct child may leave a descendant alive after
        # closing its inherited stdout. On POSIX the leader is deliberately
        # kept unreaped until after this group signal, pinning its PGID.
        # Cleanup must not call untrusted process-state methods outside a
        # guarded scope: synthetic processes and broken Popen implementations
        # can raise after the protected body has already failed.
        if os.name == "posix":
            # Never poll() before killpg(): poll() can reap the leader,
            # allowing its PGID to be recycled while descendants remain.
            # Signal the isolated group first, then reap the direct child.
            try:
                child_pid = process.pid
            except (AttributeError, OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError):
                child_pid = None
            # bool is an int subclass, but never a valid child process identifier.
            if type(child_pid) is int and child_pid > 0:
                try:
                    os.killpg(child_pid, signal.SIGKILL)
                except (OSError, ValueError, RuntimeError, TypeError):
                    pass
            try:
                process.kill()
            except (OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError):
                pass
        else:
            terminate()
        # Reap even an already-exited POSIX group leader. The previous
        # still_running-only wait left successful children as zombies.
        try:
            process.wait(timeout=1)
        except (AttributeError, subprocess.SubprocessError, OSError, ValueError, RuntimeError, TypeError):
            # A broken wait adapter must not mask an earlier sanitized failure.
            pass
        # A failed Thread.start() leaves no reader to signal finished; close
        # its pipe anyway so repeated launch failures do not leak descriptors.
        # Never close a pipe while a successfully started reader is active.
        try:
            stdout = process.stdout
        except (AttributeError, OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError):
            stdout = None
        if stdout is not None:
            # A broken synchronization primitive must not mask the original
            # scanner failure during best-effort descriptor cleanup.
            # Event state is not proof that the reader has stopped. A spurious
            # signal must never close stdout while a live reader owns it.
            if reader_completed or not reader_started:
                try:
                    stdout.close()
                except (AttributeError, OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError):
                    pass


def regular_index_blobs(context: ScanContext, *, staged_only: bool = False) -> tuple[IndexBlob, ...]:
    if context.git_root is None:
        return ()
    # An explicitly empty staged selection is valid, but a missing/malformed
    # staged-path inventory must not silently suppress scanning of secrets.
    if staged_only:
        if context.staged_paths is None:
            raise CodeGuardError("Invalid local staged Git-index path.")
        if type(context.staged_paths) not in (tuple, list, set, frozenset):
            raise CodeGuardError("Invalid local staged Git-index path.")
        if len(context.staged_paths) > MAX_INDEX_RECORDS:
            raise CodeGuardError("Invalid local staged Git-index path.")
        if not context.staged_paths:
            return ()
    # Malformed staged-path adapters must fail closed rather than escape as
    # UnicodeEncodeError/AttributeError or silently skip an indexed secret.
    try:
        selected = None
        if staged_only:
            # Do not trust overridden encode() methods on str subclasses: a
            # malformed adapter could produce arbitrary bytes or non-byte keys
            # and silently exclude indexed secrets from the selection.
            if any(type(p) is not str for p in context.staged_paths):
                raise CodeGuardError("Invalid local staged Git-index path.")
            selected = set()
            total_path_bytes = 0
            for p in context.staged_paths:
                # Every Unicode code point occupies at least one UTF-8 byte.
                # Reject an oversized single path before allocating its encoded
                # representation (which may be several times larger).
                if len(p) > MAX_INDEX_OUTPUT_BYTES - total_path_bytes:
                    raise CodeGuardError("Invalid local staged Git-index path.")
                encoded = p.encode("utf-8", "surrogateescape")
                # Bound allocation for path inventories with a small record
                # count but extremely large individual filenames. The Git
                # index output itself has the same overall byte ceiling.
                total_path_bytes += len(encoded)
                if total_path_bytes > MAX_INDEX_OUTPUT_BYTES:
                    raise CodeGuardError("Invalid local staged Git-index path.")
                selected.add(encoded)
        # Git paths cannot be empty or contain NUL. Reject invalid staged-path adapters
        # before reading the index, rather than silently scanning no matches.
        if selected is not None and any(not path or b"\0" in path for path in selected):
            raise CodeGuardError("Invalid local staged Git-index path.")
    except (UnicodeError, AttributeError, TypeError, ValueError):
        raise CodeGuardError("Invalid local staged Git-index path.") from None
    output = _read_index_output(context.git_root)
    # Reject malformed reader adapters before any framing or record parsing.
    # In particular, bytearray and str must not be treated as trusted Git output.
    if type(output) is not bytes:
        raise CodeGuardError("Malformed local Git-index object stream.")
    # Preserve the byte ceiling even if a substituted reader adapter returns
    # a complete oversized inventory without using the bounded subprocess path.
    if len(output) > MAX_INDEX_OUTPUT_BYTES:
        raise CodeGuardError("Git-index inventory exceeds the supported output limit.")
    # Preserve main's fail-closed framing check while bounding subprocess memory.
    # A truncated or doubled NUL record must never silently omit a sensitive path.
    if output and not output.endswith(b"\0"):
        raise CodeGuardError("Malformed local Git-index object stream.")
    # Reject excessive records before split() allocates a large list of
    # per-record byte strings. The output byte cap alone does not bound
    # record-object amplification for tiny NUL-delimited entries.
    if output.count(b"\0") > MAX_INDEX_RECORDS:
        raise CodeGuardError("Git-index inventory exceeds the supported record limit.")
    records = output.split(b"\0")[:-1] if output else []
    if any(not record for record in records):
        raise CodeGuardError("Malformed local Git-index object stream.")
    entries = []
    # A valid Git index cannot contain duplicate stage-zero paths. Reject
    # ambiguous inventories rather than scanning conflicting object IDs.
    seen_stage_zero_paths = set()
    seen_conflict_paths = set()
    # An unresolved path may have stages 1, 2 and 3, but never the
    # same stage twice. Reject ambiguous duplicate conflict records.
    seen_conflict_stage_paths = set()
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
        # Git ls-files --stage emits stages 0..3 only. Reject corrupt or
        # unexpected stage tokens before skipping conflict entries, rather
        # than silently omitting a potentially sensitive indexed path.
        if stage not in (b"0", b"1", b"2", b"3"):
            raise CodeGuardError("Malformed local Git-index object record.")
        # Only Git index modes are valid. Unknown modes must fail closed,
        # rather than silently skipping a potentially sensitive blob.
        if mode not in (b"100644", b"100755", b"120000", b"160000"):
            raise CodeGuardError("Malformed local Git-index object record.")
        if stage == b"0":
            # A resolved entry and an unresolved conflict cannot coexist
            # for one path in a genuine Git index. Reject mixed inventories.
            if path in seen_stage_zero_paths or path in seen_conflict_paths:
                raise CodeGuardError("Malformed local Git-index object record.")
            seen_stage_zero_paths.add(path)
        else:
            if path in seen_stage_zero_paths or (path, stage) in seen_conflict_stage_paths:
                raise CodeGuardError("Malformed local Git-index object record.")
            seen_conflict_stage_paths.add((path, stage))
            seen_conflict_paths.add(path)
        if stage != b"0" or mode not in (b"100644", b"100755"):
            continue
        if selected is None or path in selected:
            entries.append(IndexBlob(path, oid.decode("ascii")))
    return tuple(sorted(entries, key=lambda item: item.path))
