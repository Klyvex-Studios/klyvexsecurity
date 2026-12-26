# Non-gzip compressed SQLite filename cues — Issue #5 partial acceptance

## Scope

Extend the deterministic local Git filename classifier `KLY-GIT-001` to
`.db.xz`, `.sqlite.xz`, `.sqlite3.xz`, `.db.bz2`, `.sqlite.bz2`,
`.sqlite3.bz2`, `.db.zst`, `.sqlite.zst`, and `.sqlite3.zst`.
These are **medium severity / possible confidence** metadata-only review
cues, not proof of SQLite format, personal data, secrets, or compromise.
Uppercase suffixes and nested paths are supported.

The classifier inspects Git-tracked or staged **filenames only**. It never
opens, decompresses, parses, uploads, or contacts a network service.
Evidence includes only a SHA-256 digest of the path and fixed classification
text. Hashes identify a path but are not guaranteed anonymous.

## False-positive and negative boundaries

- A suffix match may represent a harmless test artifact or unrelated file.
  Explicit whole-token fixture/sample/example/template/mock/dummy/synthetic/
  fake stems, plurals in the shared exclusion set, and extension-only names
  are suppressed. A real sensitive file named as a fixture can be missed.
- `test` is **not** suppressed; real datasets may live in test environments.
- Untracked files, Git history outside the current index, unknown compression
  extensions (e.g. LZ4), arbitrary filenames, and content-level verification
  are not covered.
- No default rule severity or CI threshold is changed. Investigate matches
  locally with authorization and avoid publishing suspected data. These
  synthetic tests do not establish measured real-world false-positive rates.

## Validation

```sh
python -m unittest codeguard.tests.test_compressed_sqlite_other_formats -v
python -m unittest codeguard.tests.test_compressed_sqlite_gzip_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Four synthetic tests cover nine suffixes, uppercase/nested names, whole-token
fixture exclusions and near misses, staged-index data after worktree deletion,
deterministic redacted scan/staged/CI output, configurable policy thresholds,
and committed-versus-staged separation. The prior gzip test's `.db.xz`
negative expectation is updated to `.db.lz4` to reflect the newly supported
extension without changing its gzip acceptance criteria.

## Stack and review

This draft is stacked directly on PR #74
(`phase3/codeguard-compressed-sqlite-gzip-issue-5`) at
`e55cbad6da685d9c36238e3c58726f4b07330660`; PR #74 depends on PR
#73 and earlier PRs #17–#72. Review the four-file delta against PR #74,
not against `main`. **Not independently merge-ready** until upstream
dependencies merge and downstream branches are reconciled. This is partial
Issue #5 work; do not close #5, auto-merge, approve, or release.
