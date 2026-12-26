# Production-labelled test backup archives — Issue #5 partial acceptance

## Scope and rationale

A `test` or `tests` token in an archive filename does **not** prove its
contents are synthetic. Previously, `prod_users_test_backup.zip` and
`test-prod-users-export.tar.gz` were silently excluded even though they
explicitly indicated production or live data. This change allows whole-token
`prod`, `production`, or `live` to override **only** the ambiguous
`test`/`tests` archive exclusions, while retaining the existing requirement
for a whole-token backup/dump/export cue and a recognized archive suffix.

Strong fixture exclusions (`sample`, `example`, `template`, `fixture`,
`mock`, `dummy`, `fake`, `synthetic`, `testing`, and plural variants)
remain effective even with a production marker. Non-production
`test_users_backup.zip` remains excluded. Substrings such as `product`
do not count as a production marker. This does not change the direct
`.sql.zip`/`.bak.zip` classifiers or structured CSV/JSON export rules.

## Safety and known limits

The `KLY-GIT-001` finding remains a **medium / possible** local Git
filename review cue, not confirmation of leaked data. No archive is opened,
decompressed, uploaded, or inspected; no network calls or additional
dependencies are introduced. Finding output uses fixed descriptions and a
SHA-256 path digest, never the raw path or contents. Digests are not a
guarantee of anonymity. Filename-only detection has false positives and
false negatives; the synthetic test matrix is not a real-world accuracy
measurement.

## Validation

`codeguard/tests/test_production_test_archive_boundaries.py` contains
four synthetic tests covering positive and negative whole-token boundaries,
all supported archive suffixes, strong fixture exclusions, staged Git-index
detection after working-tree deletion, deterministic redaction, configurable
CI policy thresholds, and committed-versus-staged separation.

Run:

```sh
python -m unittest codeguard.tests.test_production_test_archive_boundaries -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Stack and review

Branch `phase3/codeguard-production-test-archive-boundary-issue-5` starts
from the exact PR #83 head
`b406045c51c3fe57c8ff804804a0e4515aa47fa7` and targets
`phase3/codeguard-production-test-export-boundary-issue-5`.
PR #83 depends on PR #82 and the earlier #17–#81 stack. Review only
this three-file delta; it is **not independently merge-ready** until
upstream PRs merge and downstream branches are safely reconciled.

Partial Issue #5 only: no `Closes #5`, approval, auto-merge, release, or
production accuracy claim. Human review and broader authorized false-positive
validation remain outstanding.
