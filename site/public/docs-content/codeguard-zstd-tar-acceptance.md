# Zstandard tar archive filename cues — Issue #5 partial acceptance

## Bounded change

CodeGuard's metadata-only Git filename scanner already recognized backup/export
archives ending in `.tar.zst`, but not the common alternative long-form
`.tar.zstd` or abbreviated `.tzst` extensions. Add these two Zstandard
tarball suffixes to the existing whole-token archive classifier.

Examples flagged as **medium / possible** include
`prod_backup.tar.zstd`, `test_prod_export.tzst` and `BACKUP.TAR.ZSTD`.
A filename match is a review cue, not evidence that the archive contains
sensitive information. Matching is case-insensitive. Archive stems must
contain a separate whole-token `backup`, `backups`, `dump`, `dumps`,
`export` or `exports` cue; `mybackup.tar.zstd` is deliberately not
treated as equivalent. Strong synthetic fixture names are excluded.
A `test` label by itself is not considered proof of safety when a separate
`prod`, `production`, or `live` token appears.

## Security and coverage boundaries

The scanner reads only local tracked/staged Git filename metadata. It never
extracts archives, reads their contents, calls network services, or emits raw
paths or credentials. Findings contain fixed messages and SHA-256 path digests.
Digests are not an anonymity guarantee. Unrecognized archive formats or
filenames without explicit whole-token backup/export cues are not inferred to
be safe. Synthetic fixtures cannot establish production accuracy.

## Regression and validation

Four tests in `codeguard/tests/test_zstd_tar_archive_paths.py` cover:
- Positive long/short Zstandard tar suffixes, case folding and existing
  `.tar.zst` behavior.
- Negative filename and fixture boundaries, including production/test labels.
- Staged Git-index behavior after working-tree deletion, deterministic
  redacted `scan` and `staged` JSON.
- CI policy thresholds and committed-versus-staged path separation.

Commands:

```sh
python -m unittest codeguard.tests.test_zstd_tar_archive_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and review gate

Stacked directly on PR #85 head
`2e92a27466eb1df28a7ea73cf4ae8d9ce394c01b`, targeting
`phase3/codeguard-compressed-backup-artifacts-issue-5`. PR #85 itself
depends on PR #84 and the earlier stack (#17–#83). Review only this
three-file delta. This PR is **not independently merge-ready** until its
upstream dependencies merge and the branch stack is reconciled.

Partial Issue #5 only: no issue closure, automatic merge, approval, archive
content inspection, release or production-accuracy claim. Human review and
broader authorized false-positive validation remain outstanding.
