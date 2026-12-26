# ZIP-packaged backup filename checks — Issue #5 partial acceptance

## Bounded change

Extend CodeGuard's deterministic `KLY-GIT-001` Git-path classifier to recognize
tracked/staged filenames ending in `.bak.zip` and `.backup.zip`, provided a
nonempty basename stem precedes the backup suffix. Matching is case-insensitive.
Both patterns are **medium severity / possible confidence** filename-only
review cues. A matching filename does not prove the ZIP contains sensitive
data, valid backup material, or credentials.

The same explicit whole-token synthetic fixture exclusions used for compressed
database filenames apply (`sample`, `example`, `fixture`, `mock`,
`synthetic`, etc.). This intentionally trades some detection coverage for
lower false-positive noise; `test` alone is not an exclusion cue. Generic
`production.zip` is not added, and near-miss suffixes do not match.
Existing independent archive-name heuristics remain unchanged.

## Security and coverage boundaries

- Git filename metadata only: no ZIP extraction, file-content reads, uploads,
  network calls, or automatic deletion.
- Fixed finding text and SHA-256 path digests are emitted; neither raw paths
  nor synthetic fixture contents appear in findings. Digests are not a
  guarantee of anonymity.
- Benign archives with backup-like names can be flagged, while actual backups
  with generic or fixture-like names can be missed. No production accuracy
  claim follows from these synthetic tests.
- No default rule activation, severity-policy change, or schema change.

## Validation commands

```sh
python -m unittest codeguard.tests.test_zipped_backup_filenames -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Four synthetic regression tests cover case-insensitive and nested paths,
fixture exclusions, suffix-only/near-miss boundaries, Git-index detection after
worktree deletion, deterministic redacted output, configurable CI thresholds,
and committed-versus-staged separation. GitHub Actions runs the supported
Python test matrix and schema/CLI checks; record the final run and its result
in the PR acceptance checklist.

## Stacked review

This dedicated checkpoint branches from PR #79 head
`d87ea60631f4bb6d58f9afefd3581313130f2fb6` and targets
`phase3/codeguard-zipped-db-artifact-filenames-issue-5`.
PR #79 depends on PR #78 and the upstream #17–#77 chain. Review only this
bounded three-file delta. **Not independently merge-ready** until upstream
dependencies merge and downstream branches are reconciled.

Partial Issue #5 only. No `Closes #5`, approval, auto-merge, or issue closure.
