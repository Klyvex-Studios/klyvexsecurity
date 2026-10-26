# Compressed log filename review cues — Issue #5 partial acceptance

## Bounded change

Extend the local, deterministic `KLY-GIT-001` Git-path scanner to recognize
tracked/staged names ending in `.log.gz`, `.log.xz`, `.log.bz2`,
`.log.zst`, `.log.zstd`, or `.log.zip`, case-insensitively. A nonempty
basename stem is required. Also recognize conservatively numbered logrotate
artifacts such as `access.log.1.gz` and `audit.log.42.xz` across the same
six compression suffixes. Numeric rotation indices are limited to 0–999,
without leading zeros; date-stamped or arbitrary suffix patterns are not
matched. These are **low severity / possible confidence**
review cues, not evidence that a file contains real logs or secrets.

The existing `.log` finding remains low severity. Explicit whole-token
synthetic fixture cues (`sample`, `fixture`, `example`, `mock`,
`synthetic`, etc.) suppress compressed-log filename findings. Generic
`.gz` or `.zip` files do not match. Existing stronger backup-archive
filename cues retain their own severity (for example `backup.log.zip`
remains a medium-severity possible backup archive).

## Privacy and coverage

- Git filename metadata only; no log-content reads, decompression, archive
  inspection, network access, or upload.
- Findings contain fixed text and SHA-256 path digests rather than raw paths,
  log content, or credentials. Path digests are not a guarantee of anonymity.
- Legitimate compressed logs may be flagged; sensitive logs with arbitrary
  names or explicit fixture tokens may be missed.
- This adds no default-on heuristic content scanner and does not change
  existing CI thresholds, schema, or policy defaults.
- Synthetic fixtures test expected classification and redaction, **not**
  measured production false-positive rates. Human validation is still needed
  before any stronger enforcement or release claim.

## Validation

```sh
python -m unittest codeguard.tests.test_compressed_log_filenames -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Five synthetic tests cover six direct and numeric-rotation suffix families,
uppercase and nested names, explicit fixture exclusions, bounded rotation
indices, suffix-only and near-miss boundaries, preserved `backup.log.zip`
severity, staged Git-index detection after worktree deletion, deterministic
redacted JSON, configurable CI thresholds, and committed-versus-staged
separation. Rotated fixtures and extension-only rotated names remain excluded. Record the final GitHub Actions results
in the PR body.

## Review stack

This checkpoint is based on PR #80 head
`4bea3ef65bb0f595c115970d9cbbfa98bc417ef9` and targets
`phase3/codeguard-zipped-backup-suffixes-issue-5`. PR #80 depends on PR
#79 and the upstream #17–#78 chain. Review only this bounded delta.
**Not independently merge-ready** until upstream dependencies merge and
downstream branches are reconciled.

Partial Issue #5 only. No `Closes #5`, approval, auto-merge, or issue closure.
