# SPDX-License-Identifier: MPL-2.0
"""Conservative local Git ignore-policy coverage check.

Checks effective Git ignore behavior for fixed representative filenames.
Never enumerates or prints repository files, ignore patterns, or file contents.
"""
from __future__ import annotations

import re
import subprocess
import threading

from codeguard.core import (
    CodeGuardError, GIT_TIMEOUT_SECONDS, SCHEMA_VERSION, ScanContext, Scanner,
)

# Fixed, synthetic probes; these are not paths discovered in the repository.
_PROBES = (
    ".env",
    ".env.production",
    ".env.local",
    ".env.production.local",
    "app/.env",
    "app/.env.production",
    "app/.env.local",
    "app/.env.production.local",
)



# A maliciously long .gitignore pattern must not be fully buffered in memory.
# The Git subprocess and its output are both bounded, and diagnostics are
# intentionally discarded rather than exposing local ignore rules or paths.
_MAX_VERBOSE_BYTES = 4096
_IGNORE_ERROR = "Unable to evaluate local Git ignore coverage."


def _bounded_check_ignore(root, probe: str) -> tuple[int, bytes]:
    try:
        process = subprocess.Popen(
            ["git", "-C", str(root), "-c", "core.excludesFile=",
             "check-ignore", "-v", "--no-index", "--", probe],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise CodeGuardError(_IGNORE_ERROR) from exc

    expired = threading.Event()

    def on_timeout() -> None:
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
            raise CodeGuardError(_IGNORE_ERROR)
        output = process.stdout.read(_MAX_VERBOSE_BYTES + 1)
        if len(output) > _MAX_VERBOSE_BYTES:
            raise CodeGuardError(_IGNORE_ERROR)
        process.wait()
        if expired.is_set() or process.returncode not in (0, 1):
            raise CodeGuardError(_IGNORE_ERROR)
        return process.returncode, output
    except (OSError, ValueError, TypeError) as exc:
        raise CodeGuardError(_IGNORE_ERROR) from exc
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


def _tracked_policy_sources(root) -> set[bytes]:
    """Only index-tracked .gitignore files can establish portable team policy."""
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-v", "-z", "--",
             ".gitignore", "app/.gitignore"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=GIT_TIMEOUT_SECONDS,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise CodeGuardError(_IGNORE_ERROR) from exc

    # -v exposes index flags that can suppress normal diff checks:
    # H = ordinary tracked; h = assume-unchanged; S/s = skip-worktree.
    # Hidden local edits must not count as shared ignore policy.
    output = result.stdout
    allowed = {b".gitignore", b"app/.gitignore"}
    if (not isinstance(output, bytes)
            or len(output) > sum(len(path) + 3 for path in allowed)
            or (output and not output.endswith(b"\0"))):
        raise CodeGuardError(_IGNORE_ERROR)
    entries = output[:-1].split(b"\0") if output else []
    sources = {}
    for entry in entries:
        if (len(entry) < 3 or entry[1:2] != b" "
                or entry[:1] not in (b"H", b"h", b"S", b"s")
                or entry[2:] not in allowed or entry[2:] in sources):
            raise CodeGuardError(_IGNORE_ERROR)
        sources[entry[2:]] = entry[:1]
    # Git check-ignore reads working-tree rules, which may contain unstaged
    # changes absent from the index. Only ordinary clean sources count.
    clean_sources = set()
    for path, flag in sources.items():
        if flag != b"H":
            continue
        try:
            status = subprocess.run(
                ["git", "-C", str(root), "diff", "--quiet", "--no-ext-diff",
                 "--", path.decode("ascii")],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=GIT_TIMEOUT_SECONDS,
                check=False,
            ).returncode
        except (OSError, subprocess.SubprocessError) as exc:
            raise CodeGuardError(_IGNORE_ERROR) from exc
        if status == 0:
            clean_sources.add(path)
        elif status != 1:
            raise CodeGuardError(_IGNORE_ERROR)
    return clean_sources


def run_ignore_coverage(context: ScanContext) -> list[dict[str, object]]:
    """Return at most one low-severity advisory for missing effective ignore coverage."""
    if context.git_root is None:
        return []
    missing = 0
    tracked_sources = _tracked_policy_sources(context.git_root)
    candidate_sources: list[bytes] = []
    for probe in _PROBES:
        # --no-index also evaluates paths that are already tracked. Verbose
        # mode identifies the winning ignore source, without emitting it.
        # Machine-local info/exclude and global excludes are not team policy.
        returncode, output = _bounded_check_ignore(context.git_root, probe)
        if returncode == 1:
            missing += 1
            continue
        # Git's verbose output is internal only; reject unexpected framing
        # rather than exposing ignore patterns, paths or command errors.
        rule, separator, checked_path = output.rstrip(b"\n").rpartition(b"\t")
        match = re.fullmatch(rb"(.+?):[0-9]+:(.*)", rule, flags=re.DOTALL)
        if not separator or checked_path != probe.encode("ascii") or match is None:
            raise CodeGuardError("Unable to evaluate local Git ignore coverage.")
        source, pattern = match.groups()
        # Git -v returns 0 even for an explicit ! negation; count that as
        # uncovered. Only a .gitignore rule is a candidate project policy.
        if pattern.startswith(b"!"):
            missing += 1
        else:
            candidate_sources.append(source.replace(b"\\", b"/"))

    # Git check-ignore reads working-tree rules. A policy file may change
    # after the initial clean-index check but before the probes complete.
    # Recheck provenance after probing and count any unstable source as
    # uncovered, rather than accepting a local-only ignore rule as shared.
    if candidate_sources:
        stable_sources = tracked_sources & _tracked_policy_sources(context.git_root)
        missing += sum(source not in stable_sources for source in candidate_sources)

    if not missing:
        return []
    return [{
        "schema_version": SCHEMA_VERSION,
        "finding_id": "git-ignore-coverage-v1",
        "rule_id": "KLY-GIT-002",
        "rule_version": "0.1.0",
        "title": "Review environment-file ignore coverage",
        "description": "One or more representative environment configuration filenames are not excluded by local Git ignore policy.",
        "severity": "low",
        "confidence": "possible",
        "scope": "codeguard",
        "evidence": [{
            "type": "git-ignore-policy",
            "summary": "Effective local Git ignore rules do not cover every tested environment filename.",
        }],
        "remediation": "Review project ignore policy and track only intentionally public configuration templates.",
        "metadata": {"uncovered_probe_count": missing, "probe_count": len(_PROBES)},
        "created_at": "2026-10-20T00:00:00Z",
    }]


def scanner() -> Scanner:
    return Scanner("git-ignore-coverage", run_ignore_coverage)
