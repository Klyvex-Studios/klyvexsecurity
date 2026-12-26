# CodeGuard Incremental Watch Mode (`klyvex dev`)

## Overview

`klyvex dev` provides a local-first, incremental filesystem watch engine (`codeguard/watch.py`) that keeps security feedback fast during active development without blindly re-running unrelated scanners or leaking unbounded memory.

## Architecture

| Component | Responsibility |
| --- | --- |
| `SnapshotState` / `take_snapshot` | Cross-platform deterministic filesystem snapshotter tracking normalized POSIX relative paths, `mtime_ns`, and `size`. Skips high-churn/noise directories (`node_modules`, `vendor`, `__pycache__`, `.ruff_cache`, `dist`, `build`, `.git/objects`, `.git/logs`, `.git/rr-cache`), never traverses symlinked directories, and excludes symlinks escaping the project root. |
| `WatchTarget` / `ScannerDependencyMap` | Maps changed paths to only the registered scanners whose inputs can be affected via glob patterns (`*.py`, `**/*.py`, `**/.gitignore`, `.git/refs/**`) or explicit `affected_paths(set[str]) -> bool` predicates. Built-in defaults route `.gitignore` and `.git/info/exclude` to `git-ignore-coverage`, `.git/index` and `.git/HEAD` to `git-path-metadata`, and `.klyvex.toml` to configuration reload. |
| `ChangeDebouncer` | Coalesces bursty filesystem events over a configurable `--debounce` window using an injectable monotonic clock (deterministic tests without sleeps). Coalesces per-path transitions (`created + deleted -> no-op`, `deleted + created -> modified`, `created + modified -> created`). |
| `FindingStore` | Maintains validated findings indexed by `(scanner_name, finding_id, location.path)` so modified/deleted files trigger atomic stale-finding removal while preserving unaffected scanners' findings intact. |
| `IncrementalWatchEngine` | Coordinates initial baseline execution, incremental polling, `.klyvex.toml` hot reload, optional path-scoped `WatchTarget.incremental_run` hooks, and deterministic `build_watch_report` output. |

## Fail-Closed & Privacy Guarantees

- **No raw secrets or paths in watch telemetry:** Reports record only safe counts (`changed_path_count`, `created_count`, `modified_count`, `deleted_count`, `tracked_file_count`), scanner names, validated/redacted findings, and truncation flags.
- **Unmapped scanners fail closed:** Any registered scanner without an explicit `WatchTarget` runs on every non-empty change batch so new scanners are never silently skipped.
- **Truncation fails closed:** If tracked files, pending events, or stored findings hit configured caps, truncation flags (`watch.truncated.*`) are emitted explicitly, `coverage_notice` warns that results are incomplete, and all registered scanners are re-evaluated on truncated change sets.
- **Config validation fails closed:** Invalid or symlinked `.klyvex.toml` edits immediately raise `CodeGuardError` (`EXIT_CONFIG`).

## Memory & Storage Bounds

| Limit Constant | Default | Behavior When Reached |
| --- | --- | --- |
| `MAX_TRACKED_FILES` | `50,000` | Stops filesystem walk deterministically in sorted order; sets `watch.truncated.tracked_files = true`. |
| `MAX_PENDING_EVENTS` | `10,000` | Stops buffering additional distinct paths; sets `watch.truncated.pending_events = true`. |
| `MAX_STORED_FINDINGS` | `5,000` | Stops consuming runaway scanner iterators at cap + 1 and bounds combined store; sets `watch.truncated.stored_findings = true`. |
| Watch loop history | O(1) | `IncrementalWatchEngine.watch()` streams cycle results to `on_cycle` without retaining historical cycle lists. |

## CLI Usage

```bash
# Run initial baseline watch snapshot and exit cleanly (deterministic JSON or text)
klyvex dev --project . --once --format json

# Run a bounded watch session (baseline + up to N-1 poll iterations)
klyvex dev --project . --max-cycles 10 --interval 0.5 --debounce 0.25

# Continuous interactive watch (Ctrl+C exits cleanly with status 0)
klyvex dev --project . --interval 0.5 --debounce 0.25
```

## Coverage Boundaries

- Change detection is stat-based (`mtime_ns`, `size`) and skips ignored build/dependency directories and root-escaping symlinks.
- `klyvex dev` evaluates only registered scanners; zero findings does not imply security.
- Built-in Git scanners (`git-path-metadata`, `git-ignore-coverage`) remain metadata-only and inspect Git index / ignore policy state rather than arbitrary untracked file contents.

## Benchmark Verification

`codeguard/tests/test_watch.py` (`LargeRepoBenchmarkTests`) builds a synthetic 600-file multi-ecosystem repository (`py_pkg`, `js_pkg`, `configs`) plus 100 ignored `node_modules` files, mutates a single `.py` file, and verifies:

1. Ignored directories are excluded (`tracked_file_count == 600`).
2. Only `py-scanner` executes on the single-file edit (`js-scanner` and `cfg-scanner` remain skipped at baseline run count `1`).
3. The path-scoped incremental runner inspects only the 1 changed file rather than all 600 files.
4. The incremental cycle completes well under bounded latency (`< 2.0s` CI ceiling; typically sub-100ms locally).
