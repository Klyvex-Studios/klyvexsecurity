# SPDX-License-Identifier: MPL-2.0
"""Internal bounded reader for Git-index regular blobs (Issue #5).

Callers must not print or serialize returned bytes. This is not a detector.
"""
from __future__ import annotations

import os
import re
import signal
import time
import subprocess
import threading
from dataclasses import dataclass
from typing import Literal

from codeguard.core import CodeGuardError, GIT_TIMEOUT_SECONDS, ScanContext
from codeguard.scanners.index_blobs import IndexBlob

MAX_BLOB_BYTES = 256 * 1024
_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")


@dataclass(frozen=True)
class BlobRead:
    status: Literal["read", "oversize"]
    content: bytes | None


def read_index_blob(
    context: ScanContext, entry: IndexBlob, *, max_bytes: int = MAX_BLOB_BYTES
) -> BlobRead:
    """Read an index object, never a working-tree path, with bounded stdout."""
    if context.git_root is None:
        raise CodeGuardError("Git-index blob reading requires a Git repository.")
    if (type(entry) is not IndexBlob or not isinstance(entry.object_id, str)
            or not _OID.fullmatch(entry.object_id)):
        raise CodeGuardError("Invalid local Git-index object identifier.")
    if type(max_bytes) is not int or not 0 < max_bytes <= MAX_BLOB_BYTES:
        raise CodeGuardError("Invalid Git-index blob read limit.")
    # Allocate all watchdog state before spawning Git: initialization failures
    # must never leave a child process outside the cleanup scope.
    try:
        expired = threading.Event()
        read_finished = threading.Event()
    except (AttributeError, OSError, OverflowError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
        raise CodeGuardError("Unable to read local Git-index blob.") from None
    try:
        git_root = os.fspath(context.git_root)
        process = subprocess.Popen(
            ["git", "-C", git_root, "cat-file", "blob", entry.object_id],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            # Prevent inherited descriptors from keeping the Git-index pipe
            # alive in unrelated descendants, especially on non-POSIX hosts.
            close_fds=True,
            start_new_session=(os.name == "posix"),
            creationflags=(
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                if os.name == "nt" else 0
            ),
        )
    except (AttributeError, OSError, OverflowError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
        raise CodeGuardError("Unable to read local Git-index blob.") from None

    def kill_child_group() -> None:
        # A descendant can inherit Git's stdout after the leader exits.
        # Signal the isolated group before reaping the leader.
        if os.name == "posix":
            try:
                pid = process.pid
            except (AttributeError, OSError, ValueError, TypeError, RuntimeError,
                    subprocess.SubprocessError):
                pid = None
            if type(pid) is int and pid > 0:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except (OSError, ValueError, TypeError, RuntimeError):
                    pass
        if os.name == "nt":
            # Keep Windows descendants in a dedicated process group when the
            # platform exposes the creation flag. CTRL_BREAK is best-effort;
            # process.kill() below remains the authoritative fallback.
            try:
                ctrl_break = getattr(signal, "CTRL_BREAK_EVENT", None)
                if ctrl_break is not None:
                    process.send_signal(ctrl_break)
            except (AttributeError, OSError, ValueError, TypeError, RuntimeError,
                    subprocess.SubprocessError):
                pass
        try:
            process.kill()
        except (AttributeError, OSError, ValueError, TypeError, RuntimeError,
                subprocess.SubprocessError):
            pass

    # A delayed watchdog callback must never extend the read deadline.
    timed_out = False

    def on_timeout() -> None:
        nonlocal timed_out
        # A callback already queued while cleanup begins must not kill a
        # completed/reaped child or race with descriptor teardown.
        try:
            completed = read_finished.is_set()
        except (AttributeError, OSError, OverflowError, ValueError, TypeError,
                RuntimeError, subprocess.SubprocessError):
            # A broken completion probe must fail closed: continue timeout
            # enforcement rather than abandoning the child and pipe.
            completed = False
        if completed:
            return
        # The deadline is authoritative even if process-state inspection fails.
        # A failed poll must not terminate the watchdog thread without trying
        # to stop the child, leaving the main thread blocked in stdout.read().
        timed_out = True
        try:
            expired.set()
        except (AttributeError, OSError, OverflowError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
            # A broken event must not prevent watchdog child termination.
            pass
        kill_child_group()

    deadline = None
    timer = None
    timer_created = False
    try:
        # Clock failures after Popen must enter cleanup, not strand Git.
        deadline = time.monotonic() + GIT_TIMEOUT_SECONDS
        timer = threading.Timer(GIT_TIMEOUT_SECONDS, on_timeout)
        # Treat a constructed timer as cleanup-owned before configuring it;
        # daemon-property failures must still reach timer.cancel() in finally.
        timer_created = True
        timer.daemon = True
        # A partially started timer may raise after scheduling its callback.
        # Cleanup must cancel any constructed timer even when start() fails.
        timer.start()
        if process.stdout is None:
            raise CodeGuardError("Unable to read local Git-index blob.") from None
        # A short read is not EOF. Keep consuming until EOF or the byte cap.
        chunks = []
        total = 0
        while True:
            if timed_out or time.monotonic() >= deadline:
                raise CodeGuardError("Unable to read local Git-index blob.")
            requested = min(65536, max_bytes + 1 - total)
            chunk = process.stdout.read(requested)
            # Enforce the read bound even for malformed/synthetic stream adapters.
            # Accept only native bytes, not subclasses with overridden behavior.
            if type(chunk) is not bytes or len(chunk) > requested:
                raise CodeGuardError("Unable to read local Git-index blob.")
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                if timed_out or expired.is_set() or time.monotonic() >= deadline:
                    raise CodeGuardError("Unable to read local Git-index blob.")
                # An already-exited, failed Git process must not be reported
                # as an ordinary oversized object. On POSIX, WNOWAIT keeps
                # the group leader waitable for killpg() in finally.
                if os.name == "posix":
                    # A pre-reaped or synthetic child cannot provide trusted
                    # WNOWAIT exit evidence for an ordinary oversize result.
                    if process.returncode is not None:
                        raise CodeGuardError("Unable to read local Git-index blob.")
                    pid = process.pid
                    if type(pid) is not int or pid <= 0 or not all(
                        hasattr(os, attr) for attr in
                        ("waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT", "CLD_EXITED")
                    ):
                        raise CodeGuardError("Unable to read local Git-index blob.")
                    status = os.waitid(
                        os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT
                    )
                    if status is not None and (
                        type(status.si_pid) is not int or status.si_pid != pid
                        or type(status.si_code) is not int
                        or status.si_code != os.CLD_EXITED
                        or type(status.si_status) is not int
                        or status.si_status != 0
                    ):
                        raise CodeGuardError("Unable to read local Git-index blob.")
                else:
                    exit_code = process.poll()
                    if exit_code is not None and (
                        type(exit_code) is not int or exit_code != 0
                    ):
                        raise CodeGuardError("Unable to read local Git-index blob.")
                return BlobRead(status="oversize", content=None)
            chunks.append(chunk)
        output = b"".join(chunks)
        if len(output) > max_bytes:
            if timed_out or expired.is_set() or time.monotonic() >= deadline:
                raise CodeGuardError("Unable to read local Git-index blob.")
            return BlobRead(status="oversize", content=None)
        # Reading stdout consumes the same deadline as child exit; never
        # grant a fresh full timeout after a slow or blocked stream read.
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CodeGuardError("Unable to read local Git-index blob.")
        if os.name == "posix":
            # Keep the session leader waitable until killpg() in finally.
            # Reaping it here could recycle its PGID while a descendant
            # still holds an inherited pipe or remains in the process group.
            if not all(hasattr(os, attr) for attr in
                       ("waitid", "P_PID", "WEXITED", "WNOHANG", "WNOWAIT", "CLD_EXITED")):
                raise CodeGuardError("Unable to read local Git-index blob.")
            pid = process.pid
            if type(pid) is not int or pid <= 0 or process.returncode is not None:
                raise CodeGuardError("Unable to read local Git-index blob.")
            while True:
                result = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if result is not None:
                    if (type(result.si_pid) is not int or result.si_pid != pid
                            or type(result.si_code) is not int
                            or result.si_code != os.CLD_EXITED
                            or type(result.si_status) is not int
                            or result.si_status != 0):
                        raise CodeGuardError("Unable to read local Git-index blob.")
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise CodeGuardError("Unable to read local Git-index blob.")
                time.sleep(min(0.01, remaining))
        else:
            process.wait(timeout=remaining)
            if type(process.returncode) is not int or process.returncode != 0:
                raise CodeGuardError("Unable to read local Git-index blob.")
        if timed_out or expired.is_set() or time.monotonic() >= deadline:
            raise CodeGuardError("Unable to read local Git-index blob.")
        return BlobRead(status="read", content=output)
    except (AttributeError, OSError, OverflowError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
        raise CodeGuardError("Unable to read local Git-index blob.") from None
    finally:
        # Publish completion before cancellation/kill so a queued watchdog
        # callback cannot race with cleanup of a completed read. A broken
        # synchronization primitive must not abort the remaining cleanup.
        try:
            read_finished.set()
        except (AttributeError, OSError, OverflowError, ValueError, TypeError,
                RuntimeError, subprocess.SubprocessError):
            pass
        if timer_created and timer is not None:
            try:
                timer.cancel()
            except (AttributeError, RuntimeError, ValueError, TypeError, OSError, subprocess.SubprocessError):
                # Timer cancellation is best-effort: never skip Git child
                # termination, bounded reaping, or pipe cleanup on failure.
                pass
        # Cleanup APIs can themselves fail on broken process handles. Never
        # replace the sanitized scanner failure with an internal exception.
        kill_child_group()
        # Reap exited children too: poll() is not guaranteed to have reaped
        # synthetic process handles. Cleanup must not add a second full Git
        # timeout after the shared deadline has already expired.
        try:
            # Killing first is best-effort. Reaping is still required even when
            # the shared read deadline has expired; timeout=0 can leave a
            # killed child as a zombie and make repeated scans accumulate
            # unreaped subprocesses. If the child is already known to have
            # exited, reap immediately; otherwise keep the cleanup wait bounded.
            try:
                exited = process.poll()
            except (AttributeError, subprocess.SubprocessError, OSError, ValueError, TypeError, RuntimeError):
                exited = None
            # Treat only a real integer return code as authoritative exit
            # evidence. Synthetic adapters and broken process wrappers may
            # return sentinels/Mocks; those still require the bounded reap
            # window so cleanup does not regress to wait(timeout=0).
            if type(exited) is int:
                cleanup_timeout = 0.0
            else:
                remaining = 0.0
                if deadline is not None:
                    try:
                        remaining = max(0.0, min(1.0, deadline - time.monotonic()))
                    except (AttributeError, OSError, OverflowError, ValueError, TypeError, RuntimeError,
                            subprocess.SubprocessError):
                        pass
                cleanup_timeout = max(0.1, remaining)
            process.wait(timeout=cleanup_timeout)
        except (AttributeError, subprocess.SubprocessError, OSError, ValueError, TypeError, RuntimeError):
            pass
        # A broken Popen.stdout descriptor accessor must not mask the original
        # sanitized read or timer failure during best-effort cleanup.
        try:
            stdout = process.stdout
        except (AttributeError, OSError, OverflowError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
            stdout = None
        if stdout is not None:
            try:
                stdout.close()
            except (AttributeError, OSError, OverflowError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
                pass
