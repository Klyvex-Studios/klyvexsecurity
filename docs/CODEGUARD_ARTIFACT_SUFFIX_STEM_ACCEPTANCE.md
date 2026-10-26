# Generic data/log suffix stem boundaries — Issue #5 partial acceptance

## Scope

The deterministic, Git-metadata-only `KLY-GIT-001` classifier now requires
a nonempty basename stem for ordinary database/export/backup suffixes
(`.sql`, `.dump`, `.bak`, `.backup`, `.db`, `.sqlite`, `.sqlite3`) and
`.log`. Bare extension-only names no longer trigger low/medium review cues.
Nested/case-variant filenames with nonempty stems remain detectable.

The same stem rule applies to compressed database suffixes and SQLite
sidecars (`.db-wal`, `.sqlite-shm`, `.sqlite3-journal`, and other variants).
An extension-only sidecar name no longer triggers a review cue; a sidecar
with a nonempty database stem still does. Existing explicit compressed
sample/fixture exclusions are unchanged.
This is a filename-boundary correction, not a new rule or a change in defaults.

## Privacy, evidence and tradeoffs

- A matching name is still **possible-confidence**, not proof that data,
  credentials or production logs are present.
- Only Git path metadata is read. No database, log, key or archive contents
  are parsed, printed, transmitted or uploaded.
- Reports contain generic fixed descriptions and SHA-256 path digests, never
  raw filenames. Digests can be guessed and are not anonymity guarantees.
- A truly sensitive file named only `.db`, `.sql`, `.log`, or a bare
  sidecar suffix such as `.db-wal` will now be missed by this filename
  heuristic. This deliberate false-negative tradeoff
  reduces ambiguous low/medium findings. Other independent scanners may
  still flag a file on separate evidence.
- Synthetic fixtures demonstrate regression behavior, **not measured
  real-world false-positive rates**. No new rule is promoted to default-on.

## Validation

```sh
python -m unittest codeguard.tests.test_artifact_suffix_stem_boundaries -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Four synthetic tests cover bare suffixes and near misses, positive and
compressed/sidecar regressions (including all nine extension-only SQLite
sidecars), staged-index behavior after worktree deletion,
deterministic redaction, configurable CI thresholds and committed/staged
separation.

## Stacked review

This bounded Issue #5 checkpoint is based on the exact PR #77 head
`412cf7b6cf5795bd0802d0315549d5d81d560a60` and targets
`phase3/codeguard-key-suffix-stem-boundaries-issue-5`. PR #77 itself depends
on #76 and the earlier #17–#75 chain. Review only this three-file delta;
**not independently merge-ready** until upstream dependencies land and
downstream branches are safely reconciled.

No auto-merge, approval or issue closure. Issue #5 remains open.
