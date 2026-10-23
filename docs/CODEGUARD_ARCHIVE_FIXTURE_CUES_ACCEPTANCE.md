# CodeGuard archive fixture-cue exclusions — Issue #5 (partial)

## Scope and stack

This checkpoint is stacked on PR #32 (`phase3/codeguard-archive-format-coverage-issue-5`), with upstream PRs #31 through #17. It is **not independently merge-ready** until upstream changes are reviewed, merged and safely reconciled. The pull request must target PR #32's head branch.

Only the filename-only Git archive candidate rule changes. Whole-token fixture indicators `examples`, `samples`, `fixtures`, `fake`, `synthetic` and `testing` now suppress the conservative archive advisory, alongside the existing sample tokens. No exclusions are added to the structured-data-export rule or other scanners. No archive is opened, content inspected, external service contacted, or sensitive path displayed.

## Acceptance and synthetic validation

`codeguard/tests/test_archive_fixture_cues.py` contains 8 positive and 8 negative **synthetic** TAR/ZIP/TGZ/7z examples, checks whole-token boundaries, and asserts that structured CSV and SQL export rules retain their existing behavior. The temporary Git fixture validates both `scan` and `staged`, output determinism, redacted metadata, hashed path references and absence of fixture filenames/content in emitted output.

Expected on this labeled synthetic matrix: 8/8 positives recognized and 8/8 negative fixture examples excluded. These counts are regression fixtures, **not** a measured field false-positive rate or evidence of production recall. A genuine backup with a fixture cue in its name can be missed. Every archive finding remains `confidence=possible`, never proof of exposed data.

## Gates

- [x] Scanner change and synthetic tests scoped to the archive rule.
- [x] GitHub Actions push workflow #39895399237 passed on commit `3ec3f963bbf6c38c62678932c54725fdf910f6af` with Python 3.11 and 3.13 CLI jobs (unit tests, shared JSON schema validation and entry-point smoke checks).
- [ ] Human review and upstream stack integration.
- [ ] Broader authorized-repository false-positive/false-negative study before changing default rule confidence or claiming Issue #5 complete.

Do not auto-merge, approve, close Issue #5 or use `Closes #5` for this partial checkpoint.
