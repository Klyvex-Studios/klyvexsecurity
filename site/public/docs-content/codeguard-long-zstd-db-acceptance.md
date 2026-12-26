# Long-form .zstd database artifact filenames — Issue #5 partial acceptance

## Scope

Add the conventional long-form Zstandard suffix `.zstd` to the existing
deterministic, local, Git-metadata-only `KLY-GIT-001` classifier for
`.sql.zstd`, `.dump.zstd`, `.db.zstd`, `.sqlite.zstd`, and
`.sqlite3.zstd`. This complements the existing short-form `.zst` support.
Nested paths and case variants are recognized.

All matches remain **medium severity / possible confidence** review cues.
The classifier never opens, parses, decompresses, uploads, or transmits file
contents, and cannot establish whether a file actually contains a database,
sensitive information, or compromised credentials. Findings retain fixed
classification text and a path SHA-256 digest rather than paths or contents;
a digest is not a guarantee of anonymity.

## False-positive / false-negative boundaries

- A matching filename may be benign, empty, or unrelated to the claimed
  format. Only a review cue is emitted.
- Whole-token explicit fixture/sample/example/template/mock/dummy/synthetic/
  fake names and bare extension-only filenames are excluded consistently with
  existing compressed-database behavior. A real file deliberately named
  `sample` can be missed. `test` is intentionally not excluded.
- Untracked files, historical Git objects outside the index, renamed exports,
  other compression extensions, and content validation remain out of scope.
- No new default-on rule, severity escalation, or CI threshold change.
  Synthetic regressions do not measure real-world false-positive rates.

## Validation

```sh
python -m unittest codeguard.tests.test_long_zstd_db_suffixes -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Four synthetic tests cover all five suffixes, uppercase/nested paths, near
misses, fixture and extension-only exclusions, staged-index behavior after
worktree deletion, deterministic redacted scan/staged/CI output, configurable
policy thresholds, and committed-versus-staged separation.

## Dependency and review

This draft is stacked directly on PR #75
(`phase3/codeguard-compressed-sqlite-xz-bz2-zst-issue-5`) at
`f39b36196345989d050b8141cec744478c6a82e7`.
PR #75 depends on PR #74 and the earlier chain #17–#73. Review only this
three-file delta against PR #75. It is **not independently merge-ready**
until upstream dependencies merge and downstream branches are reconciled.
Issue #5 remains open; this is a bounded partial acceptance checkpoint.
No auto-merge, approval, or issue closure.
