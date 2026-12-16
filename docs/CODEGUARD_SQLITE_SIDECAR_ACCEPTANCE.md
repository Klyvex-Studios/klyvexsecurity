# CodeGuard SQLite sidecar filename cues — partial Issue #5

## Scope

Extend the existing **local-only, deterministic, metadata-only** Git path
scanner (KLY-GIT-001) to recognize tracked/staged SQLite sidecar filenames.
SQLite write-ahead logs (`-wal`), shared-memory sidecars (`-shm`) and
rollback journals (`-journal`) may contain transaction or recovery data
that developers did not intend to commit.

Only recognize these suffixes **after** `.db`, `.sqlite` or `.sqlite3`.
For example, `synthetic.db-wal` is a possible finding, but
`notes.db-wal.txt` and `synthetic.sqlite-shm.example` are not.
Case-insensitive matching follows the existing filename classifier.

All matches are **medium severity**, **possible confidence**, and use the
fixed `possible-database-sidecar filename` metadata pattern. Filenames are
hashed; file paths and contents are never emitted or inspected. These
indicators are not proof of sensitive data. The existing rule is unchanged
in its activation/registration behavior.

## Acceptance checks

- [x] Synthetic classification matrix covers all 3 database suffixes
  crossed with all 3 sidecar suffixes and uppercase filename input.
- [x] Negative fixtures cover sample/template suffixes and incomplete
  or embedded sidecar suffixes.
- [x] Git-index fixture verifies staged paths remain detectable when
  the worktree file has been removed without staging the deletion.
- [x] Findings remain deterministic and contain no raw filename or
  synthetic file content; confidence stays `possible`.
- [x] After commit, staged-only mode reports no files while full tracked
  mode still reports the committed sidecar filenames.
- [ ] Human review and upstream PR stack reconciliation.

## Validation

Run from the repository root:

```sh
python -m unittest discover -s codeguard/tests -p 'test_*.py'
python scripts/validate_schemas.py
python -m codeguard --help
```

GitHub Actions CI result and tested commit are recorded in the PR body.
No production secrets, live databases, network access, scanning of file
contents, rule enablement, merge or issue closure is in scope.

This is **one partial checkpoint** toward Issue #5 and must not use
`Closes #5`.
