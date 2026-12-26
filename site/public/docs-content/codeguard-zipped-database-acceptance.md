# ZIP-packaged database artifact filename checks — Issue #5 partial acceptance

## Scope and evidence

Extend the existing deterministic Git-path classifier `KLY-GIT-001` to flag
tracked/staged names ending in `.sql.zip`, `.dump.zip`, `.db.zip`,
`.sqlite.zip`, or `.sqlite3.zip`, provided a nonempty basename stem precedes
the database suffix. Case-insensitive matching is inherited from the scanner.
These are **medium severity / possible confidence** review cues, not proof
that a ZIP contains a database, personal data, or credentials.

The existing explicit whole-token fixture exclusions apply to these ZIP
suffixes (`sample`, `example`, `fixture`, `mock`, etc.). Generic
`database.zip` and `production.zip` names are deliberately not added:
they do not establish a specific database-export format. Other independent
archive rules may still match their own explicit backup/export cues.

## Security and coverage boundaries

- Only Git-tracked/staged **filename metadata** is examined; the scanner does
  not open, decompress, upload, or transmit ZIP files.
- Output retains fixed descriptions and SHA-256 path digests, not raw paths
  or file contents. Digests are not anonymity guarantees.
- A real export with a misleading fixture name or a generic ZIP filename
  can be missed. A benign ZIP with a database-like name may be flagged.
  These tradeoffs require human review; synthetic tests do not establish
  production false-positive/false-negative rates.
- No change to policy defaults, rule severity, shared schemas, network access,
  or default-on rule selection.

## Synthetic validation

```sh
python -m unittest codeguard.tests.test_zipped_database_filenames -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Four tests cover five ZIP suffixes, uppercase/nested names, fixture/near-miss
boundaries, staged-index detection after worktree deletion, deterministic
redacted JSON, configurable CI thresholds, and committed/staged separation.
All fixture file contents are synthetic placeholders.

## Stacked review and acceptance

This checkpoint branches from PR #78 head
`eaaa3b47ca0d451688b4e3d12618d8879c2535d0` and targets
`phase3/codeguard-artifact-suffix-stem-boundaries-issue-5`.
PR #78 depends on #77 and the earlier #17–#76 chain. Review only this
three-file delta. **Not independently merge-ready** until upstream PRs
land and branches are safely reconciled.

This is partial Issue #5 implementation. No `Closes #5`, auto-merge,
approval, or issue closure.
