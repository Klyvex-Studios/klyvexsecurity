# CodeGuard Redis CLI history filenames — partial Issue #5

## Bounded implementation

Extend the local, deterministic Git metadata rule `KLY-GIT-001` to recognize the exact conventional `.rediscli_history` basename, including nested and case-variant Git paths. The existing CLI-history category emits **medium severity / possible confidence** with fixed pattern `possible-cli-history filename`.

Redis CLI history may contain interactive commands (including authentication commands), but a filename match is **not evidence** of actual credentials, a populated history file, or compromise. The scanner never reads history contents, connects to Redis, invokes Redis commands, or contacts a network. It emits only a deterministic SHA-256 digest of the Git path.

## Coverage, false positives, and negatives

- Recognizes `.rediscli_history`, `nested/.rediscli_history`, and case variants when Git-tracked or staged.
- Excludes `rediscli_history`, `.rediscli_historyx`, `.rediscli_history.txt`, and `.example`, `.sample`, `.template`, `.dist` suffixes.
- Custom Redis CLI history paths, untracked files, and secrets in unrelated files are outside this filename-only cue.
- Legitimate, empty, or intentionally synthetic history files can trigger a possible-exposure review cue. A SHA-256 path digest is redacted output, not anonymity against guessed paths.
- Existing `.psql_history` and Redis persistence filename classifications remain unchanged.
- No real-world false-positive rate is claimed from synthetic fixtures. Representative authorized-repository measurement is still required before promoting rule defaults or release.

## Synthetic acceptance

`codeguard/tests/test_rediscli_history_paths.py` adds four tests for exact/nested/casefold matching, near misses and sample exclusions, staged index versus deleted worktree behavior, deterministic redacted output and SHA-256 path hashes, CI thresholds, and committed versus staged inventories.

Reproduce:

```sh
python -m unittest codeguard.tests.test_rediscli_history_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and review

Branch `phase3/codeguard-rediscli-history-path-issue-5` starts from exact PR #95 head `982763a9ea3f0b917207c2104c85159ef6d2bad4` and targets `phase3/codeguard-rclone-config-paths-issue-5`. PR #95 depends on PR #94 and the preceding PR #17–#93 chain. Review only this bounded three-file delta; this draft is **not independently merge-ready** until upstream dependencies merge and downstream branches are safely reconciled.

This is partial Issue #5. Do not use `Closes #5`, auto-merge, approve, or close the issue.
