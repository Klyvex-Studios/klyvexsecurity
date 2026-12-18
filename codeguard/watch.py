# SPDX-License-Identifier: MPL-2.0
"""Incremental local filesystem watch engine for CodeGuard (klyvex dev).

Provides deterministic filesystem snapshotting, scanner dependency mapping,
change debouncing, atomic stale-finding pruning, and strict memory/storage
bounds so watch mode scales cleanly on large repositories while failing closed.
"""

from __future__ import annotations

import functools
import json
import math
import os
import posixpath
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Mapping, Sequence

from .core import (
    SCHEMA_VERSION,
    CodeGuardError,
    ScanContext,
    Scanner,
    ScannerRegistry,
    load_settings,
    validate_finding,
)

MAX_TRACKED_FILES = 50_000
MAX_PENDING_EVENTS = 10_000
MAX_STORED_FINDINGS = 5_000

DEFAULT_POLL_INTERVAL = 0.5
DEFAULT_DEBOUNCE_SECONDS = 0.25

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        "vendor",
        "__pycache__",
        ".ruff_cache",
        "dist",
        "build",
    }
)
DEFAULT_IGNORED_REL_PREFIXES: tuple[str, ...] = (
    ".git/objects",
    ".git/logs",
    ".git/rr-cache",
)
CONFIG_PATHS: frozenset[str] = frozenset({".klyvex.toml"})

_SCANNER_NAME_RE = re.compile(r"[a-z][a-z0-9_-]{0,63}")
_WILDCARD_CHARS = frozenset("*?[")


def _validate_positive_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise CodeGuardError(f"{name} must be a positive integer.")
    return value


def _validate_non_negative_seconds(value: object, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or float(value) < 0.0
    ):
        raise CodeGuardError(f"{name} must be a finite non-negative number.")
    return float(value)


def normalize_rel_path(path: str) -> str:
    """Normalize a project-relative path to POSIX separators without escaping root."""
    if not isinstance(path, str) or "\x00" in path:
        raise CodeGuardError("Invalid relative path.")
    raw = path.replace("\\", "/")
    while raw.startswith("./"):
        raw = raw[2:]
    raw = raw.lstrip("/")
    if not raw or raw == ".":
        return ""
    normalized = posixpath.normpath(raw)
    if normalized == ".":
        return ""
    if normalized == ".." or normalized.startswith("../"):
        raise CodeGuardError("Relative path must stay within project root.")
    return normalized


@functools.lru_cache(maxsize=512)
def _compile_glob_regex(pattern: str) -> re.Pattern[str]:
    """Compile a POSIX glob pattern supporting '*', '?', '[...]', and '**'."""
    parts: list[str] = ["^"]
    idx = 0
    length = len(pattern)
    while idx < length:
        char = pattern[idx]
        if char == "*":
            if idx + 1 < length and pattern[idx + 1] == "*":
                if idx + 2 < length and pattern[idx + 2] == "/":
                    parts.append("(?:.*/)?")
                    idx += 3
                else:
                    parts.append(".*")
                    idx += 2
            else:
                parts.append("[^/]*")
                idx += 1
        elif char == "?":
            parts.append("[^/]")
            idx += 1
        elif char == "[":
            end = idx + 1
            if end < length and pattern[end] in ("!", "^"):
                end += 1
            if end < length and pattern[end] == "]":
                end += 1
            while end < length and pattern[end] != "]":
                end += 1
            if end >= length:
                parts.append(re.escape(char))
                idx += 1
            else:
                body = pattern[idx + 1 : end]
                if body.startswith("!"):
                    body = "^" + body[1:]
                parts.append("[" + body + "]")
                idx = end + 1
        else:
            parts.append(re.escape(char))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def path_matches_pattern(rel_path: str, pattern: str) -> bool:
    """Return True when normalized POSIX relative path matches glob/path pattern."""
    norm_path = normalize_rel_path(rel_path)
    norm_pattern = normalize_rel_path(pattern)
    if not norm_path or not norm_pattern:
        return False
    if norm_path == norm_pattern:
        return True
    has_wildcard = any(ch in _WILDCARD_CHARS for ch in norm_pattern)
    if not has_wildcard:
        return False
    if "/" not in norm_pattern:
        basename = norm_path.rsplit("/", 1)[-1]
        compiled = _compile_glob_regex(norm_pattern)
        return compiled.match(norm_path) is not None or compiled.match(basename) is not None
    return _compile_glob_regex(norm_pattern).match(norm_path) is not None


@dataclass(frozen=True)
class FileStat:
    """Minimal stat signature for deterministic change detection."""

    mtime_ns: int
    size: int


@dataclass(frozen=True)
class ChangeSet:
    """Deterministic, sorted set of created, modified, and deleted relative paths."""

    created: tuple[str, ...] = ()
    modified: tuple[str, ...] = ()
    deleted: tuple[str, ...] = ()
    truncated: bool = False

    @property
    def all_changed(self) -> frozenset[str]:
        return frozenset(self.created) | frozenset(self.modified) | frozenset(self.deleted)

    @property
    def is_empty(self) -> bool:
        return not (self.created or self.modified or self.deleted)

    @property
    def total_count(self) -> int:
        return len(self.created) + len(self.modified) + len(self.deleted)


@dataclass(frozen=True)
class SnapshotState:
    """Bounded deterministic snapshot of a project filesystem tree."""

    root: Path
    files: Mapping[str, FileStat]
    truncated: bool = False
    max_tracked_files: int = MAX_TRACKED_FILES
    skipped_symlinks: int = 0

    def diff(self, newer: SnapshotState) -> ChangeSet:
        """Compute created, modified, and deleted relative paths from self -> newer."""
        old_files = self.files
        new_files = newer.files
        created = sorted(path for path in new_files if path not in old_files)
        deleted = sorted(path for path in old_files if path not in new_files)
        modified = sorted(
            path
            for path, stat in new_files.items()
            if path in old_files and old_files[path] != stat
        )
        return ChangeSet(
            created=tuple(created),
            modified=tuple(modified),
            deleted=tuple(deleted),
            truncated=self.truncated or newer.truncated,
        )


def _symlink_escapes_root(entry_path: Path, resolved_root: Path) -> bool:
    """Return True if a symlink target resolves outside the project root."""
    try:
        resolved_target = entry_path.resolve(strict=False)
    except (OSError, RuntimeError, ValueError):
        return True
    try:
        return not resolved_target.is_relative_to(resolved_root)
    except (OSError, ValueError):
        return True


def take_snapshot(
    root: str | Path,
    *,
    max_tracked_files: int = MAX_TRACKED_FILES,
    ignored_dirs: Iterable[str] = DEFAULT_IGNORED_DIRS,
    ignored_rel_prefixes: Iterable[str] = DEFAULT_IGNORED_REL_PREFIXES,
) -> SnapshotState:
    """Capture a bounded, deterministic filesystem snapshot rooted at ``root``.

    Skips configured noise directories (such as ``.git/objects``, ``node_modules``,
    ``vendor``, ``__pycache__``, ``.ruff_cache``, ``dist``, ``build``), never
    traverses symlinked directories, and excludes symlinks escaping ``root``.
    """
    cap = _validate_positive_int(max_tracked_files, "max_tracked_files")
    try:
        root_path = Path(root).expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise CodeGuardError("The project path must be an existing directory.") from exc
    if not root_path.is_dir():
        raise CodeGuardError("The project path must be an existing directory.")

    ignored_dir_set = frozenset(ignored_dirs)
    normalized_prefixes = tuple(
        p for p in (normalize_rel_path(item) for item in ignored_rel_prefixes) if p
    )

    files: dict[str, FileStat] = {}
    truncated = False
    skipped_symlinks = 0
    stack: list[tuple[Path, str]] = [(root_path, "")]

    while stack and not truncated:
        current_dir, rel_prefix = stack.pop()
        try:
            with os.scandir(current_dir) as iterator:
                entries = sorted(iterator, key=lambda item: item.name)
        except OSError as exc:
            if current_dir == root_path:
                raise CodeGuardError("Unable to inspect project directory.") from exc
            continue

        pending_dirs: list[tuple[Path, str]] = []
        for entry in entries:
            name = entry.name
            if "\x00" in name:
                continue
            rel_path = f"{rel_prefix}/{name}" if rel_prefix else name

            if any(
                rel_path == prefix or rel_path.startswith(prefix + "/")
                for prefix in normalized_prefixes
            ):
                continue

            entry_path = Path(entry.path)
            try:
                is_symlink = entry.is_symlink()
            except OSError:
                continue

            if is_symlink:
                if _symlink_escapes_root(entry_path, root_path):
                    skipped_symlinks += 1
                    continue
                try:
                    if entry_path.is_dir():
                        skipped_symlinks += 1
                        continue
                except OSError:
                    skipped_symlinks += 1
                    continue
                if len(files) >= cap:
                    truncated = True
                    break
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                files[rel_path] = FileStat(mtime_ns=st.st_mtime_ns, size=st.st_size)
                continue

            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue

            if is_dir:
                if name in ignored_dir_set:
                    continue
                pending_dirs.append((entry_path, rel_path))
                continue

            try:
                is_file = entry.is_file(follow_symlinks=False)
            except OSError:
                continue
            if not is_file:
                continue

            if len(files) >= cap:
                truncated = True
                break

            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            files[rel_path] = FileStat(mtime_ns=st.st_mtime_ns, size=st.st_size)

        if not truncated and pending_dirs:
            for item in reversed(pending_dirs):
                stack.append(item)

    return SnapshotState(
        root=root_path,
        files=files,
        truncated=truncated,
        max_tracked_files=cap,
        skipped_symlinks=skipped_symlinks,
    )


@dataclass(frozen=True)
class WatchTarget:
    """Declares which changed paths can affect a registered scanner."""

    scanner_name: str
    patterns: tuple[str, ...] = ()
    affected_paths: Callable[[set[str]], bool] | None = None
    reload_on_config: bool = True
    incremental_run: (
        Callable[[ScanContext, ChangeSet], Iterable[Mapping[str, object]]] | None
    ) = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.scanner_name, str)
            or _SCANNER_NAME_RE.fullmatch(self.scanner_name) is None
        ):
            raise CodeGuardError("Invalid watch target scanner name.")
        if self.affected_paths is not None and not callable(self.affected_paths):
            raise CodeGuardError("Watch target affected_paths must be callable.")
        if self.incremental_run is not None and not callable(self.incremental_run):
            raise CodeGuardError("Watch target incremental_run must be callable.")
        if not isinstance(self.reload_on_config, bool):
            raise CodeGuardError("Watch target reload_on_config must be a boolean.")
        normalized = tuple(normalize_rel_path(p) for p in self.patterns if p)
        object.__setattr__(self, "patterns", normalized)

    def matches(self, changed_paths: Iterable[str]) -> bool:
        """Return True if any changed path affects this scanner."""
        normalized = {
            norm for raw in changed_paths if (norm := normalize_rel_path(raw))
        }
        if not normalized:
            return False
        if self.affected_paths is not None:
            try:
                if bool(self.affected_paths(normalized)):
                    return True
            except Exception:
                raise RuntimeError("Watch target matcher failed.") from None
        if self.patterns:
            for path in normalized:
                if any(path_matches_pattern(path, pat) for pat in self.patterns):
                    return True
        return False


class ScannerDependencyMap:
    """Maps changed repository paths to only the affected registered scanners."""

    def __init__(self, targets: Iterable[WatchTarget] = ()) -> None:
        self._targets: dict[str, WatchTarget] = {}
        for target in targets:
            self.register(target)

    def register(self, target: WatchTarget, *, replace: bool = False) -> None:
        if not isinstance(target, WatchTarget):
            raise CodeGuardError("Dependency map entries must be WatchTarget instances.")
        if not replace and target.scanner_name in self._targets:
            raise CodeGuardError("Watch target already registered for scanner.")
        self._targets[target.scanner_name] = target

    def register_matcher(
        self,
        scanner_name: str,
        *,
        patterns: Sequence[str] = (),
        affected_paths: Callable[[set[str]], bool] | None = None,
        reload_on_config: bool = True,
        incremental_run: (
            Callable[[ScanContext, ChangeSet], Iterable[Mapping[str, object]]] | None
        ) = None,
        replace: bool = False,
    ) -> WatchTarget:
        target = WatchTarget(
            scanner_name=scanner_name,
            patterns=tuple(patterns),
            affected_paths=affected_paths,
            reload_on_config=reload_on_config,
            incremental_run=incremental_run,
        )
        self.register(target, replace=replace)
        return target

    def get(self, scanner_name: str) -> WatchTarget | None:
        return self._targets.get(scanner_name)

    def has(self, scanner_name: str) -> bool:
        return scanner_name in self._targets

    def affected_scanners(
        self,
        changed_paths: Iterable[str],
        registered_names: Iterable[str],
        *,
        config_changed: bool = False,
        truncated: bool = False,
    ) -> tuple[str, ...]:
        """Select only the registered scanners whose inputs are affected."""
        ordered_names = tuple(sorted(set(registered_names)))
        if not ordered_names:
            return ()

        normalized = {
            norm for raw in changed_paths if (norm := normalize_rel_path(raw))
        }
        effective_config_changed = config_changed or bool(
            normalized.intersection(CONFIG_PATHS)
        )

        # Fail closed when change tracking was truncated: every registered scanner
        # must be re-evaluated because some changed paths may have been dropped.
        if truncated:
            return ordered_names

        if not normalized and not effective_config_changed:
            return ()

        affected: list[str] = []
        for name in ordered_names:
            target = self._targets.get(name)
            if target is None:
                # Fail closed for registered scanners with no explicit dependency map.
                affected.append(name)
                continue
            if effective_config_changed and target.reload_on_config:
                affected.append(name)
                continue
            if target.matches(normalized):
                affected.append(name)
        return tuple(affected)


def default_dependency_map() -> ScannerDependencyMap:
    """Create the default dependency map for built-in CodeGuard scanners."""
    dep_map = ScannerDependencyMap()
    dep_map.register_matcher(
        "git-path-metadata",
        patterns=(
            ".git/index",
            ".git/HEAD",
            ".git/packed-refs",
            ".git/refs/**",
        ),
        reload_on_config=True,
    )
    dep_map.register_matcher(
        "git-ignore-coverage",
        patterns=(
            ".gitignore",
            "**/.gitignore",
            ".git/info/exclude",
            ".git/index",
        ),
        reload_on_config=True,
    )
    dep_map.register_matcher(
        "git-index-secret-assignments-experimental",
        patterns=(
            ".git/index",
            ".git/HEAD",
        ),
        reload_on_config=True,
    )
    dep_map.register_matcher(
        "dependency-inventory",
        patterns=(
            "package.json",
            "**/package.json",
            "package-lock.json",
            "**/package-lock.json",
            "composer.json",
            "**/composer.json",
            "composer.lock",
            "**/composer.lock",
            "requirements.txt",
            "**/requirements.txt",
            "pyproject.toml",
            "**/pyproject.toml",
            "Cargo.toml",
            "**/Cargo.toml",
            "Cargo.lock",
            "**/Cargo.lock",
            "Gemfile",
            "**/Gemfile",
            "Gemfile.lock",
            "**/Gemfile.lock",
            "Pipfile",
            "**/Pipfile",
            "Pipfile.lock",
            "**/Pipfile.lock",
            "build.gradle",
            "**/build.gradle",
            "build.gradle.kts",
            "**/build.gradle.kts",
            "go.mod",
            "**/go.mod",
            "go.sum",
            "**/go.sum",
            "packages.lock.json",
            "**/packages.lock.json",
            "pnpm-lock.yaml",
            "**/pnpm-lock.yaml",
            "poetry.lock",
            "**/poetry.lock",
            "pom.xml",
            "**/pom.xml",
            "uv.lock",
            "**/uv.lock",
            "yarn.lock",
            "**/yarn.lock",
        ),
        reload_on_config=True,
    )
    dep_map.register_matcher(
        "appsec-sinks",
        patterns=(
            "*.php",
            "**/*.php",
            "*.phtml",
            "**/*.phtml",
            "*.js",
            "**/*.js",
            "*.mjs",
            "**/*.mjs",
            "*.cjs",
            "**/*.cjs",
            "*.jsx",
            "**/*.jsx",
            "*.ts",
            "**/*.ts",
            "*.mts",
            "**/*.mts",
            "*.cts",
            "**/*.cts",
            "*.tsx",
            "**/*.tsx",
            "*.py",
            "**/*.py",
            "*.yml",
            "**/*.yml",
            "*.yaml",
            "**/*.yaml",
            ".env",
            "**/.env",
            ".env.*",
            "**/.env.*",
        ),
        reload_on_config=True,
    )
    return dep_map


class ChangeDebouncer:
    """Coalesces bursty filesystem changes over a configurable debounce window.

    Uses an injectable monotonic clock so tests run deterministically without sleeps.
    """

    def __init__(
        self,
        debounce_seconds: float = DEFAULT_DEBOUNCE_SECONDS,
        *,
        max_pending_events: int = MAX_PENDING_EVENTS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._debounce_seconds = _validate_non_negative_seconds(
            debounce_seconds, "debounce_seconds"
        )
        self._max_pending_events = _validate_positive_int(
            max_pending_events, "max_pending_events"
        )
        resolved_clock = time.monotonic if clock is None else clock
        if not callable(resolved_clock):
            raise CodeGuardError("Debouncer clock must be callable.")
        self._clock = resolved_clock
        self._created: set[str] = set()
        self._modified: set[str] = set()
        self._deleted: set[str] = set()
        self._last_event_at: float | None = None
        self._truncated = False
        self._dropped_events = 0

    @property
    def debounce_seconds(self) -> float:
        return self._debounce_seconds

    @property
    def max_pending_events(self) -> int:
        return self._max_pending_events

    @property
    def pending_count(self) -> int:
        return len(self._created) + len(self._modified) + len(self._deleted)

    @property
    def has_pending(self) -> bool:
        return self.pending_count > 0 or self._truncated

    @property
    def truncated(self) -> bool:
        return self._truncated

    @property
    def dropped_events(self) -> int:
        return self._dropped_events

    def _try_add(self, bucket: set[str], path: str) -> None:
        if path in bucket:
            return
        if self.pending_count >= self._max_pending_events:
            self._truncated = True
            self._dropped_events += 1
            return
        bucket.add(path)

    def record(self, changes: ChangeSet, *, now: float | None = None) -> None:
        """Record a ChangeSet into the debouncer, coalescing per-path transitions."""
        if changes.is_empty and not changes.truncated:
            return

        timestamp = self._clock() if now is None else float(now)
        if changes.truncated:
            self._truncated = True

        for raw in changes.created:
            path = normalize_rel_path(raw)
            if not path:
                continue
            if path in self._deleted:
                self._deleted.remove(path)
                self._try_add(self._modified, path)
            elif path not in self._modified:
                self._try_add(self._created, path)

        for raw in changes.modified:
            path = normalize_rel_path(raw)
            if not path:
                continue
            if path in self._created:
                continue
            if path in self._deleted:
                self._deleted.remove(path)
            self._try_add(self._modified, path)

        for raw in changes.deleted:
            path = normalize_rel_path(raw)
            if not path:
                continue
            if path in self._created:
                # Created and deleted within the same un-flushed burst: net no-op.
                self._created.remove(path)
                continue
            if path in self._modified:
                self._modified.remove(path)
            self._try_add(self._deleted, path)

        if self.has_pending:
            self._last_event_at = timestamp
        else:
            self._last_event_at = None

    def is_ready(self, *, now: float | None = None) -> bool:
        """Return True when pending changes have settled past the debounce window."""
        if not self.has_pending or self._last_event_at is None:
            return False
        current = self._clock() if now is None else float(now)
        return (current - self._last_event_at) >= self._debounce_seconds

    def time_until_ready(self, *, now: float | None = None) -> float | None:
        """Return remaining seconds until ready, or None if nothing is pending."""
        if not self.has_pending or self._last_event_at is None:
            return None
        current = self._clock() if now is None else float(now)
        remaining = self._debounce_seconds - (current - self._last_event_at)
        return max(0.0, remaining)

    def flush(self, *, force: bool = False, now: float | None = None) -> ChangeSet | None:
        """Return and clear coalesced changes if settled (or forced)."""
        if not self.has_pending:
            return None
        if not force and not self.is_ready(now=now):
            return None
        result = ChangeSet(
            created=tuple(sorted(self._created)),
            modified=tuple(sorted(self._modified)),
            deleted=tuple(sorted(self._deleted)),
            truncated=self._truncated,
        )
        self._created.clear()
        self._modified.clear()
        self._deleted.clear()
        self._last_event_at = None
        self._truncated = False
        self._dropped_events = 0
        return result


def _finding_sort_key(value: Mapping[str, object]) -> tuple[str, str, int, str]:
    location = value.get("location")
    path = str(location.get("path", "")) if isinstance(location, Mapping) else ""
    line = int(location.get("line", 0)) if isinstance(location, Mapping) else 0
    return (str(value["rule_id"]), path, line, str(value["finding_id"]))


def _finding_norm_path(finding: Mapping[str, object]) -> str | None:
    location = finding.get("location")
    if not isinstance(location, Mapping):
        return None
    raw_path = location.get("path")
    if not isinstance(raw_path, str) or not raw_path:
        return None
    try:
        norm = normalize_rel_path(raw_path)
    except CodeGuardError:
        return None
    return norm or None


class FindingStore:
    """Bounded, indexed store of validated findings keyed by scanner, ID, and path."""

    def __init__(self, *, max_stored_findings: int = MAX_STORED_FINDINGS) -> None:
        self._max_stored_findings = _validate_positive_int(
            max_stored_findings, "max_stored_findings"
        )
        self._by_scanner: dict[str, dict[str, dict[str, object]]] = {}
        self._by_scanner_path: dict[tuple[str, str], set[str]] = {}
        self._owner: dict[str, str] = {}
        self._truncated_scanners: set[str] = set()
        self._store_truncated = False
        self._dropped_count = 0

    @property
    def max_stored_findings(self) -> int:
        return self._max_stored_findings

    @property
    def truncated(self) -> bool:
        return self._store_truncated or bool(self._truncated_scanners)

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    def __len__(self) -> int:
        return len(self._owner)

    def _remove_finding_id(self, scanner_name: str, finding_id: str) -> None:
        bucket = self._by_scanner.get(scanner_name)
        if not bucket or finding_id not in bucket:
            return
        finding = bucket.pop(finding_id)
        self._owner.pop(finding_id, None)
        path = _finding_norm_path(finding)
        if path is not None:
            key = (scanner_name, path)
            ids = self._by_scanner_path.get(key)
            if ids is not None:
                ids.discard(finding_id)
                if not ids:
                    self._by_scanner_path.pop(key, None)
        if not bucket:
            self._by_scanner.pop(scanner_name, None)

    def _insert_finding(self, scanner_name: str, finding: dict[str, object]) -> None:
        finding_id = str(finding["finding_id"])
        bucket = self._by_scanner.setdefault(scanner_name, {})
        bucket[finding_id] = finding
        self._owner[finding_id] = scanner_name
        path = _finding_norm_path(finding)
        if path is not None:
            self._by_scanner_path.setdefault((scanner_name, path), set()).add(finding_id)

    def _enforce_global_cap(self) -> None:
        total = len(self._owner)
        if total <= self._max_stored_findings:
            self._store_truncated = False
            self._dropped_count = 0
            return
        # Keep the deterministically first max_stored_findings records.
        all_items: list[tuple[str, dict[str, object]]] = []
        for scanner_name, bucket in self._by_scanner.items():
            for finding in bucket.values():
                all_items.append((scanner_name, finding))
        all_items.sort(key=lambda pair: _finding_sort_key(pair[1]))
        overflow = all_items[self._max_stored_findings :]
        for scanner_name, finding in overflow:
            self._remove_finding_id(scanner_name, str(finding["finding_id"]))
            self._truncated_scanners.add(scanner_name)
        self._store_truncated = True
        self._dropped_count = len(overflow)

    def replace_scanner_findings(
        self,
        scanner_name: str,
        findings: Sequence[dict[str, object]],
        *,
        scanner_truncated: bool = False,
    ) -> None:
        """Atomically replace all stored findings belonging to ``scanner_name``."""
        new_ids: set[str] = set()
        for finding in findings:
            fid = str(finding["finding_id"])
            if fid in new_ids:
                raise CodeGuardError("Duplicate Finding ID generated.")
            existing_owner = self._owner.get(fid)
            if existing_owner is not None and existing_owner != scanner_name:
                raise CodeGuardError("Duplicate Finding ID generated.")
            new_ids.add(fid)

        # Atomic swap after collision checks succeed.
        old_ids = list(self._by_scanner.get(scanner_name, ()))
        for fid in old_ids:
            self._remove_finding_id(scanner_name, fid)

        for finding in findings:
            self._insert_finding(scanner_name, finding)

        if scanner_truncated:
            self._truncated_scanners.add(scanner_name)
        else:
            self._truncated_scanners.discard(scanner_name)

        self._enforce_global_cap()

    def update_scanner_paths(
        self,
        scanner_name: str,
        affected_paths: Iterable[str],
        findings: Sequence[dict[str, object]],
        *,
        scanner_truncated: bool = False,
    ) -> None:
        """Atomically replace findings for specific paths owned by ``scanner_name``."""
        normalized_paths = {
            norm for raw in affected_paths if (norm := normalize_rel_path(raw))
        }
        to_remove: set[str] = set()
        for path in normalized_paths:
            to_remove.update(self._by_scanner_path.get((scanner_name, path), ()))

        new_ids: set[str] = set()
        for finding in findings:
            fid = str(finding["finding_id"])
            if fid in new_ids:
                raise CodeGuardError("Duplicate Finding ID generated.")
            existing_owner = self._owner.get(fid)
            if existing_owner is not None and existing_owner != scanner_name:
                raise CodeGuardError("Duplicate Finding ID generated.")
            # If the same scanner re-emits an ID from an unaffected path, treat as duplicate.
            if (
                existing_owner == scanner_name
                and fid not in to_remove
                and fid in self._by_scanner.get(scanner_name, ())
            ):
                to_remove.add(fid)
            new_ids.add(fid)

        for fid in to_remove:
            self._remove_finding_id(scanner_name, fid)

        for finding in findings:
            self._insert_finding(scanner_name, finding)

        if scanner_truncated:
            self._truncated_scanners.add(scanner_name)
        else:
            self._truncated_scanners.discard(scanner_name)

        self._enforce_global_cap()

    def prune_deleted_paths(
        self,
        deleted_paths: Iterable[str],
        *,
        exclude_scanners: Iterable[str] = (),
    ) -> int:
        """Remove stale findings whose location.path was deleted."""
        excluded = set(exclude_scanners)
        normalized = {
            norm for raw in deleted_paths if (norm := normalize_rel_path(raw))
        }
        if not normalized:
            return 0
        removed = 0
        matching_keys = [
            (scanner_name, path)
            for (scanner_name, path) in list(self._by_scanner_path)
            if path in normalized and scanner_name not in excluded
        ]
        for scanner_name, path in matching_keys:
            ids = list(self._by_scanner_path.get((scanner_name, path), ()))
            for fid in ids:
                self._remove_finding_id(scanner_name, fid)
                removed += 1
        return removed

    def findings_for_scanner(self, scanner_name: str) -> list[dict[str, object]]:
        bucket = self._by_scanner.get(scanner_name, {})
        return sorted(bucket.values(), key=_finding_sort_key)

    def sorted_findings(self) -> list[dict[str, object]]:
        all_findings = [
            finding
            for bucket in self._by_scanner.values()
            for finding in bucket.values()
        ]
        return sorted(all_findings, key=_finding_sort_key)


@dataclass(frozen=True)
class WatchCycleResult:
    """Result of a single baseline or incremental watch cycle."""

    cycle: int
    baseline: bool
    changes: ChangeSet
    scanners_run: tuple[str, ...]
    scanners_skipped: tuple[str, ...]
    config_reloaded: bool
    tracked_file_count: int
    snapshot_truncated: bool
    events_truncated: bool
    findings_truncated: bool
    duration_ms: float
    report: dict[str, object]


@dataclass(frozen=True)
class WatchRunSummary:
    """Bounded summary returned when a watch loop terminates."""

    cycles_emitted: int
    poll_iterations: int
    interrupted: bool
    last_result: WatchCycleResult


def _execute_bounded_scanner(
    runner: Callable[[], Iterable[Mapping[str, object]]],
    *,
    max_findings: int,
) -> tuple[list[dict[str, object]], bool]:
    """Run one scanner with sanitized errors, schema validation, and hard finding cap."""
    try:
        iterator = iter(runner())
    except Exception:
        raise RuntimeError("Scanner execution failed.") from None

    collected: list[dict[str, object]] = []
    seen: set[str] = set()
    truncated = False

    while True:
        try:
            raw = next(iterator)
        except StopIteration:
            break
        except Exception:
            raise RuntimeError("Scanner execution failed.") from None

        finding = validate_finding(raw)
        identity = str(finding["finding_id"])
        if identity in seen:
            raise CodeGuardError("Duplicate Finding ID generated.")
        seen.add(identity)

        if len(collected) >= max_findings:
            truncated = True
            break
        collected.append(finding)

    collected.sort(key=_finding_sort_key)
    return collected, truncated


def build_watch_report(
    context: ScanContext,
    registry: ScannerRegistry,
    findings: list[dict[str, object]],
    *,
    cycle: int,
    baseline: bool,
    changes: ChangeSet,
    scanners_run: Sequence[str],
    scanners_skipped: Sequence[str],
    config_reloaded: bool,
    tracked_file_count: int,
    max_tracked_files: int,
    max_pending_events: int,
    max_stored_findings: int,
    snapshot_truncated: bool,
    events_truncated: bool,
    findings_truncated: bool,
) -> dict[str, object]:
    """Build a deterministic, privacy-safe JSON-compatible watch report."""
    any_truncated = snapshot_truncated or events_truncated or findings_truncated
    if not registry.names:
        coverage_notice = (
            "No detection scanners are registered. Zero findings does not imply security."
        )
    elif any_truncated:
        coverage_notice = (
            "Watch state reached configured safety bounds; results are truncated and incomplete."
        )
    else:
        coverage_notice = "Only registered scanner rules were evaluated; coverage is limited."

    report: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "mode": "dev",
        "project_root": str(context.root),
        "git_repository": context.git_root is not None,
        "staged_file_count": None,
        "scanners": list(registry.names),
        "findings": findings,
        "finding_count": len(findings),
        "coverage_notice": coverage_notice,
        "watch": {
            "cycle": cycle,
            "baseline": baseline,
            "changed_path_count": changes.total_count,
            "created_count": len(changes.created),
            "modified_count": len(changes.modified),
            "deleted_count": len(changes.deleted),
            "scanners_run": list(scanners_run),
            "scanners_skipped": list(scanners_skipped),
            "tracked_file_count": tracked_file_count,
            "config_reloaded": config_reloaded,
            "limits": {
                "max_tracked_files": max_tracked_files,
                "max_pending_events": max_pending_events,
                "max_stored_findings": max_stored_findings,
            },
            "truncated": {
                "tracked_files": snapshot_truncated,
                "pending_events": events_truncated,
                "stored_findings": findings_truncated,
                "any": any_truncated,
            },
        },
    }
    try:
        json.dumps(report, sort_keys=True, ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise CodeGuardError("Unable to serialize watch report.") from exc
    return report


class IncrementalWatchEngine:
    """Orchestrates bounded snapshots, debouncing, dependency dispatch, and finding state."""

    def __init__(
        self,
        context: ScanContext,
        registry: ScannerRegistry,
        *,
        dependency_map: ScannerDependencyMap | None = None,
        debounce_seconds: float = DEFAULT_DEBOUNCE_SECONDS,
        max_tracked_files: int = MAX_TRACKED_FILES,
        max_pending_events: int = MAX_PENDING_EVENTS,
        max_stored_findings: int = MAX_STORED_FINDINGS,
        ignored_dirs: Iterable[str] = DEFAULT_IGNORED_DIRS,
        ignored_rel_prefixes: Iterable[str] = DEFAULT_IGNORED_REL_PREFIXES,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(context, ScanContext):
            raise CodeGuardError("Watch engine requires a valid ScanContext.")
        if not isinstance(registry, ScannerRegistry):
            raise CodeGuardError("Watch engine requires a valid ScannerRegistry.")
        self._context = context
        self._registry = registry
        self._dependency_map = (
            default_dependency_map() if dependency_map is None else dependency_map
        )
        self._max_tracked_files = _validate_positive_int(
            max_tracked_files, "max_tracked_files"
        )
        self._max_pending_events = _validate_positive_int(
            max_pending_events, "max_pending_events"
        )
        self._max_stored_findings = _validate_positive_int(
            max_stored_findings, "max_stored_findings"
        )
        self._ignored_dirs = frozenset(ignored_dirs)
        self._ignored_rel_prefixes = tuple(ignored_rel_prefixes)
        resolved_clock = time.monotonic if clock is None else clock
        if not callable(resolved_clock):
            raise CodeGuardError("Watch engine clock must be callable.")
        self._clock = resolved_clock
        self._debouncer = ChangeDebouncer(
            debounce_seconds,
            max_pending_events=self._max_pending_events,
            clock=resolved_clock,
        )
        self._store = FindingStore(max_stored_findings=self._max_stored_findings)
        self._snapshot: SnapshotState | None = None
        self._cycle = 0

    @property
    def context(self) -> ScanContext:
        return self._context

    @property
    def snapshot(self) -> SnapshotState | None:
        return self._snapshot

    @property
    def debouncer(self) -> ChangeDebouncer:
        return self._debouncer

    @property
    def store(self) -> FindingStore:
        return self._store

    @property
    def cycle(self) -> int:
        return self._cycle

    def _scanner_by_name(self, name: str) -> Scanner:
        # Access registered Scanner object inside package boundary without modifying core.py.
        scanners: Mapping[str, Scanner] = getattr(self._registry, "_scanners", {})
        if name not in scanners:
            raise CodeGuardError("Requested scanner is not registered.")
        return scanners[name]

    def _take_snapshot(self) -> SnapshotState:
        return take_snapshot(
            self._context.root,
            max_tracked_files=self._max_tracked_files,
            ignored_dirs=self._ignored_dirs,
            ignored_rel_prefixes=self._ignored_rel_prefixes,
        )

    def run_baseline(self) -> WatchCycleResult:
        """Capture the initial snapshot and run all registered scanners."""
        started = self._clock()
        self._snapshot = self._take_snapshot()
        registered = self._registry.names

        for name in registered:
            scanner = self._scanner_by_name(name)
            findings, scanner_truncated = _execute_bounded_scanner(
                lambda s=scanner: s.run(self._context),
                max_findings=self._max_stored_findings,
            )
            self._store.replace_scanner_findings(
                name, findings, scanner_truncated=scanner_truncated
            )

        self._cycle += 1
        elapsed_ms = max(0.0, (self._clock() - started) * 1000.0)
        empty_changes = ChangeSet(truncated=self._snapshot.truncated)
        sorted_findings = self._store.sorted_findings()
        report = build_watch_report(
            self._context,
            self._registry,
            sorted_findings,
            cycle=self._cycle,
            baseline=True,
            changes=empty_changes,
            scanners_run=registered,
            scanners_skipped=(),
            config_reloaded=False,
            tracked_file_count=len(self._snapshot.files),
            max_tracked_files=self._max_tracked_files,
            max_pending_events=self._max_pending_events,
            max_stored_findings=self._max_stored_findings,
            snapshot_truncated=self._snapshot.truncated,
            events_truncated=False,
            findings_truncated=self._store.truncated,
        )
        return WatchCycleResult(
            cycle=self._cycle,
            baseline=True,
            changes=empty_changes,
            scanners_run=registered,
            scanners_skipped=(),
            config_reloaded=False,
            tracked_file_count=len(self._snapshot.files),
            snapshot_truncated=self._snapshot.truncated,
            events_truncated=False,
            findings_truncated=self._store.truncated,
            duration_ms=elapsed_ms,
            report=report,
        )

    def poll_changes(self, *, now: float | None = None) -> ChangeSet:
        """Take a fresh snapshot, diff against prior state, and feed the debouncer."""
        if self._snapshot is None:
            raise CodeGuardError("Baseline scan must run before polling for changes.")
        newer = self._take_snapshot()
        diff = self._snapshot.diff(newer)
        self._snapshot = newer
        self._debouncer.record(diff, now=now)
        return diff

    def flush_ready(
        self, *, force: bool = False, now: float | None = None
    ) -> WatchCycleResult | None:
        """Apply coalesced changes if settled past debounce window (or forced)."""
        changes = self._debouncer.flush(force=force, now=now)
        if changes is None:
            return None
        return self.apply_changes(changes)

    def poll_once(
        self, *, force_flush: bool = False, now: float | None = None
    ) -> WatchCycleResult | None:
        """Poll filesystem once and execute an incremental cycle if changes settled."""
        self.poll_changes(now=now)
        return self.flush_ready(force=force_flush, now=now)

    def apply_changes(self, changes: ChangeSet) -> WatchCycleResult:
        """Re-run only scanners affected by ``changes`` and update findings atomically."""
        if self._snapshot is None:
            self._snapshot = self._take_snapshot()
        started = self._clock()

        all_changed = changes.all_changed
        config_changed = bool(all_changed.intersection(CONFIG_PATHS))
        config_reloaded = False
        if config_changed:
            new_settings = load_settings(self._context.root)
            self._context = ScanContext(
                root=self._context.root,
                git_root=self._context.git_root,
                staged_paths=self._context.staged_paths,
                settings=new_settings,
            )
            config_reloaded = True

        registered = self._registry.names
        any_input_truncated = changes.truncated or self._snapshot.truncated
        affected = self._dependency_map.affected_scanners(
            all_changed,
            registered,
            config_changed=config_changed,
            truncated=any_input_truncated,
        )
        affected_set = set(affected)
        skipped = tuple(name for name in registered if name not in affected_set)

        # Prune findings pointing to deleted files for scanners that will not do a full replace.
        if changes.deleted:
            self._store.prune_deleted_paths(changes.deleted, exclude_scanners=affected_set)

        for name in affected:
            scanner = self._scanner_by_name(name)
            target = self._dependency_map.get(name)
            use_incremental = (
                target is not None
                and target.incremental_run is not None
                and not config_changed
                and not any_input_truncated
            )
            if use_incremental and target is not None and target.incremental_run is not None:
                inc_runner = target.incremental_run
                findings, scanner_truncated = _execute_bounded_scanner(
                    lambda fn=inc_runner, c=changes: fn(self._context, c),
                    max_findings=self._max_stored_findings,
                )
                self._store.update_scanner_paths(
                    name,
                    all_changed,
                    findings,
                    scanner_truncated=scanner_truncated,
                )
            else:
                findings, scanner_truncated = _execute_bounded_scanner(
                    lambda s=scanner: s.run(self._context),
                    max_findings=self._max_stored_findings,
                )
                self._store.replace_scanner_findings(
                    name,
                    findings,
                    scanner_truncated=scanner_truncated,
                )

        self._cycle += 1
        elapsed_ms = max(0.0, (self._clock() - started) * 1000.0)
        sorted_findings = self._store.sorted_findings()
        report = build_watch_report(
            self._context,
            self._registry,
            sorted_findings,
            cycle=self._cycle,
            baseline=False,
            changes=changes,
            scanners_run=affected,
            scanners_skipped=skipped,
            config_reloaded=config_reloaded,
            tracked_file_count=len(self._snapshot.files),
            max_tracked_files=self._max_tracked_files,
            max_pending_events=self._max_pending_events,
            max_stored_findings=self._max_stored_findings,
            snapshot_truncated=self._snapshot.truncated,
            events_truncated=changes.truncated,
            findings_truncated=self._store.truncated,
        )
        return WatchCycleResult(
            cycle=self._cycle,
            baseline=False,
            changes=changes,
            scanners_run=affected,
            scanners_skipped=skipped,
            config_reloaded=config_reloaded,
            tracked_file_count=len(self._snapshot.files),
            snapshot_truncated=self._snapshot.truncated,
            events_truncated=changes.truncated,
            findings_truncated=self._store.truncated,
            duration_ms=elapsed_ms,
            report=report,
        )

    def watch(
        self,
        *,
        interval: float = DEFAULT_POLL_INTERVAL,
        max_cycles: int | None = None,
        once: bool = False,
        on_cycle: Callable[[WatchCycleResult], None] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> WatchRunSummary:
        """Run the watch loop with bounded memory and clean KeyboardInterrupt handling."""
        poll_interval = _validate_non_negative_seconds(interval, "interval")
        if max_cycles is not None:
            max_cycles = _validate_positive_int(max_cycles, "max_cycles")
        sleep_fn = time.sleep if sleep is None else sleep
        if not callable(sleep_fn):
            raise CodeGuardError("Watch sleep callback must be callable.")

        baseline = self.run_baseline()
        if on_cycle is not None:
            on_cycle(baseline)

        last_result = baseline
        cycles_emitted = 1
        poll_iterations = 0
        interrupted = False

        if once or max_cycles == 1:
            return WatchRunSummary(
                cycles_emitted=cycles_emitted,
                poll_iterations=poll_iterations,
                interrupted=interrupted,
                last_result=last_result,
            )

        try:
            while max_cycles is None or (poll_iterations + 1) < max_cycles:
                sleep_fn(poll_interval)
                poll_iterations += 1
                result = self.poll_once()
                if result is not None:
                    cycles_emitted += 1
                    last_result = result
                    if on_cycle is not None:
                        on_cycle(result)
        except KeyboardInterrupt:
            interrupted = True

        return WatchRunSummary(
            cycles_emitted=cycles_emitted,
            poll_iterations=poll_iterations,
            interrupted=interrupted,
            last_result=last_result,
        )
