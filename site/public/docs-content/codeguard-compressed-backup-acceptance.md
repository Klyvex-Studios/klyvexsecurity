# Compressed backup artifacts — Issue #5 partial acceptance

## Scope

The Git filename scanner already flagged `users.bak`, `users.backup`,
`users.bak.zip`, and `users.backup.zip`, but silently missed ordinary
compressed backup names such as `users.bak.gz` and `db.backup.zstd`.
This bounded change adds the two conventional backup extensions (`.bak`
and `.backup`) with five compression extensions (`.gz`, `.xz`,
`.bz2`, `.zst`, `.zstd`) to the **metadata-only** `KLY-GIT-001`
review classifier. Matching is case-insensitive and requires a nonempty
basename stem; extension-only `.bak.gz` is excluded.

Existing strong whole-token fixture cues (`sample`, `example`,
`template`, `fixture`, `mock`, `dummy`, `synthetic`, etc.)
continue to suppress compressed artifact matches. A `test` label alone
is **not** proof of synthetic contents, so `test_users.bak.xz` remains
a review cue. Unsupported suffixes are not guessed. Earlier `.sql`,
`.dump`, SQLite, ZIP, archive and log behavior is preserved.

## Security and limits

Findings remain **medium / possible**, not confirmed leaks. The scanner
uses only local Git-tracked or staged filename metadata; it does not
open, decompress, upload, inspect, or transmit file contents. Findings
contain fixed descriptions and SHA-256 path digests, not raw paths or
credentials. A digest is not an anonymity guarantee. Synthetic fixtures
cannot establish production false-positive rates or comprehensive
coverage.

## Acceptance and validation

Four synthetic regression tests in
`codeguard/tests/test_compressed_backup_paths.py` cover:

- All ten newly supported suffixes, case folding and unchanged ZIP rules.
- Empty-stem, fixture and unsupported-extension false-positive boundaries.
- Git-index staged behavior after working-tree deletion, deterministic
  redacted `scan` and `staged` output.
- Configurable CI severity thresholds and tracked-versus-staged behavior.

Run:

```sh
python -m unittest codeguard.tests.test_compressed_backup_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and review gate

This branch starts from exact PR #84 head
`53e661b91ef6925ff9261e1fa5e16cb8ec4de9c5` and targets
`phase3/codeguard-production-test-archive-boundary-issue-5`.
PR #84 depends on PR #83 and the earlier PR #17–#82 stack. Review
**only this branch's delta**. This PR is not independently merge-ready
until upstream dependencies merge and the stack is safely reconciled.

Partial Issue #5 only: do not close the issue, approve or auto-merge,
claim production accuracy, or treat a pending review gate as green.
Human review and broader authorized false-positive validation remain.
