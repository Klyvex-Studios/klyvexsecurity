# CodeGuard staged Git filename inventory bounds — Issue #5 (partial)

## Dependency and scope

This checkpoint is stacked on PR #34 (`phase3/codeguard-bounded-tracked-paths-issue-5`), which itself depends on PRs #33–#17. Its PR must target PR #34's head, not `main`. It is **not independently merge-ready**; no merge, approval, or Issue #5 closure is implied.

The `staged` command previously collected the complete `git diff --cached --name-only --diff-filter=ACMR -z` output using `subprocess.run(capture_output=True)` before parsing it. This made the staged filename inventory unbounded in memory despite Git's existing execution timeout.

This change reads at most **16 MiB + 1 byte** from a shell-free, local-only Git subprocess, with the existing **10-second** timeout and explicit process cleanup. It rejects inventories over 16 MiB or **100,000 paths**, malformed non-NUL-terminated or empty-record output, Git failures and process-launch failures without emitting source paths, raw Git stderr, or partial JSON reports. Normal Git-index filename selection, sorting and surrogate-escape decoding are retained. The reader does not inspect staged content, invoke network services, or modify Git state.

This is a resource/security boundary, **not** a new credential detector or a measured real-world false-positive rate. Git-tracked path enumeration (PR #34) and Git-index blob readers remain unchanged.

## Synthetic acceptance

`codeguard/tests/test_staged_path_bounds.py` covers:

- Empty index, deterministic sorted staged names and CLI count.
- Staged Git-index paths after their worktree file has been removed.
- A deliberately tiny output cap: fail closed, no partial JSON, no filename leak.
- A deliberately tiny record cap: fail closed, no partial JSON.
- Git subprocess launch failure: sanitized exception without private diagnostics.
- Malformed/truncated Git output: fail closed.
- Leading/interior/trailing empty NUL records, including a lone NUL: fail closed with sanitized CLI error and no partial JSON; a valid single NUL-terminated path still passes.

Run these commands on Python 3.11 and 3.13:

```bash
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
python -m codeguard ci --project . --format json
```

Verified on 2026-10-23: [GitHub Actions run #39923271412](https://github.com/Klyvex-Studios/klyvexsecurity/actions/runs/39923271412) completed successfully for Python **3.11** and **3.13**. Both jobs passed schema validation, the complete CodeGuard unittest suite, and CLI smoke checks at source/test commit `513c4fdc`. Subsequent documentation-only commits do not change tested code. No separate local test execution is claimed.

## Boundaries and follow-up

The staged filename cap may reject exceptionally large repositories instead of silently returning a clean scan. No full source-value secret scanner is enabled by this checkpoint. Issue #5 still requires further rule-level validation and privacy/false-positive review before completion. Existing upstream PR review gates and dependency reconciliation remain required.

## 2026-10-23 follow-up: malformed record boundary

A follow-up review found that the initial staged parser skipped empty records even when Git returned an otherwise NUL-terminated byte stream. This could mask a malformed inventory. The parser now rejects leading, repeated and otherwise empty NUL records before decoding or reporting paths. Synthetic regression cases assert both direct API and CLI fail-closed behavior without leaking filenames. The change remains scoped to PR #35; upstream PR #34 and other stacked branches are unchanged. CI for the follow-up commit must be verified separately before claiming its acceptance passed.
