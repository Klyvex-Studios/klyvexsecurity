# Uncompressed numeric log rotations — Issue #5 partial acceptance

## Bounded implementation

Extend local, deterministic `KLY-GIT-001` Git-path classification to recognize
uncompressed logrotate-style names such as `access.log.1`, `audit.log.42`,
and `events.log.999`. The basename stem must be nonempty. Numeric indices
are restricted to **0–999 without leading zeros**, case-insensitively;
date-stamped, padded, negative, and arbitrary dotted suffixes are excluded.

These findings are **low severity / possible confidence** filename review
cues. A filename does not prove a file contains real logs, private data, or
credentials. Explicit whole-token fixture names (`sample`, `fixture`,
`example`, `synthetic`, etc.) are excluded to limit noise.

Existing uncompressed `.log`, compressed `.log.gz` and numbered compressed
log detections retain their classifications. Backup archives such as
`backup.log.zip` retain the stronger existing medium-severity cue.

## Security and privacy boundaries

- Read only local Git filename/index metadata. No log contents, decompression,
  network access, upload, remote lookups, or filesystem watch mode.
- Findings use fixed evidence strings and SHA-256 path digests, never raw
  filenames or log content. Hashes are not an anonymity guarantee.
- No policy defaults, shared schemas, content rules, or CI thresholds change.
- Benign log rotations can be flagged; real sensitive logs with other names
  or explicit fixture tokens can be missed. This is not a production accuracy
  estimate and does not replace the Issue #5 false-positive review.

## Validation

```sh
python -m unittest codeguard.tests.test_rotated_plain_log_filenames -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Four synthetic regression tests cover case and nested paths, index boundaries,
fixture and near-miss exclusions, unchanged compressed-log and archive
precedence, staged-index behavior after worktree deletion, deterministic
redacted JSON, configurable CI exit thresholds, and committed-versus-staged
separation. Record the verified GitHub Actions outcome in the PR body.

## Dependency and review gate

Branch `phase3/codeguard-rotated-plain-log-filenames-issue-5` starts at
PR #81 head `0e5b9544dce6a5a73c68d7a1570ab9e636bf8f93`
and targets PR #81 branch
`phase3/codeguard-compressed-log-filenames-issue-5`. PR #81 depends on
PR #80 and the upstream PR #17–#79 stack. This PR is **not independently
merge-ready** until upstream branches land and are safely reconciled.

No real data, production false-positive claims, auto-merge, approval, release,
or issue closure. Partial Issue #5 only; intentionally no `Closes #5`.
