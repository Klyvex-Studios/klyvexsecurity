# CodeGuard SQLite shell history filenames — partial Issue #5

## Bounded implementation

Extend local, deterministic Git metadata rule `KLY-GIT-001` to recognize the conventional `.sqlite_history` basename, including nested and case-variant Git paths. The existing CLI-history category emits **medium severity / possible confidence** with fixed pattern `possible-cli-history filename`.

The SQLite interactive shell can save SQL commands in a history file. A filename match is **not evidence** that the file contains private data, credentials, a real SQLite session, or any compromise. The scanner never opens the file, executes SQL, invokes SQLite, or contacts a network. Only a SHA-256 digest of the Git path enters the finding metadata.

## Coverage and limitations

- Recognizes `.sqlite_history`, `nested/.sqlite_history`, and case variants when Git-tracked or staged.
- Excludes `sqlite_history`, `.sqlite_historyx`, `.sqlite_history.txt`, and `.example`, `.sample`, `.template`, `.dist` suffixes.
- Untracked files, customized history paths, and secrets embedded in unrelated files are outside this filename-only cue.
- Empty, harmless, or synthetic history files can still trigger a possible-exposure review cue. A path SHA-256 digest does not prevent guessing likely path names.
- Existing `.psql_history` and Redis persistence classifications remain unchanged.
- Synthetic fixtures cannot establish a real-world false-positive rate. Authorized-repository measurement remains necessary before rule-default promotion or release.

## Synthetic acceptance

`codeguard/tests/test_sqlite_history_paths.py` adds four tests for exact/nested/casefold matching; near misses and fixture exclusions; staged index versus deleted worktree; deterministic redacted output and path hashes; CI thresholds; and committed versus staged inventory.

Reproduce:

```sh
python -m unittest codeguard.tests.test_sqlite_history_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Stack and review

Branch `phase3/codeguard-sqlite-history-path-issue-5` starts from exact PR #96 head `fb4788d6ff306c346feb3682093fc51932a45ddc` and targets `phase3/codeguard-rediscli-history-path-issue-5`. PR #96 depends on PR #95 and the preceding PR #17–#94 chain. Review only this bounded three-file delta. This draft is **not independently merge-ready** until its upstream dependencies land and stacked branches are safely reconciled.

This is partial Issue #5. Do not use `Closes #5`, auto-merge, approve, or close the issue.
