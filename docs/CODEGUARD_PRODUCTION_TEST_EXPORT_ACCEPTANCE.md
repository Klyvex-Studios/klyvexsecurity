# Production-labelled test exports — Issue #5 partial acceptance

## Security boundary and rationale

A filename containing `test` or `tests` is **not evidence of synthetic
contents**. Previously, `prod_users_test_export.csv` and
`test-prod-users-export.jsonl` were suppressed even though they explicitly
indicated production/live data. This bounded correction lets the whole-token
markers `prod`, `production`, or `live` override **only** the ambiguous
`test`/`tests` exclusion, when the existing subject + export/production
requirements are also satisfied.

Strong fixture markers (`sample`, `example`, `template`, `fixture`,
`mock`, `dummy`) still suppress findings, even if `prod` appears.
Non-production `test-users-export.csv` remains excluded. Substring matches
like `product` do not count as production. Existing CSV versus structured
JSON/TSV/JSONL/NDJSON pattern labels and severity are unchanged.

## Safety and limitations

This is a local Git filename-only `KLY-GIT-001` review cue at **medium
severity / possible confidence**, never proof that personal data was exposed.
No file content, credential, raw path, network request, archive extraction,
schema change, policy default, or experimental secret-assignment rule is
introduced. Output retains fixed text and SHA-256 path digests; digests are
not an anonymity guarantee. Filenames can be misleading; the synthetic
matrix is **not** a measured real-world false-positive rate.

## Regression and acceptance

`codeguard/tests/test_production_test_export_boundaries.py` includes four
synthetic tests for positive and negative token boundaries, CSV/structured
classification, strong fixture exclusions, staged Git-index behavior after
working-tree deletion, deterministic redaction, configurable CI thresholds,
and staged-versus-committed separation.

Run:

```sh
python -m unittest codeguard.tests.test_production_test_export_boundaries -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and review gate

Dedicated branch `phase3/codeguard-production-test-export-boundary-issue-5`
is stacked directly on PR #82 head
`cf15199c4b15d428105204e682a0429d51605fb3`, targeting
`phase3/codeguard-rotated-plain-log-filenames-issue-5`. PR #82 depends on
PR #81 and the earlier Issue #5 stack through PR #17. Review **only the
three-file delta**; this PR is **not independently merge-ready** until its
upstream stack merges and is reconciled.

Partial Issue #5 only: no `Closes #5`, approval, auto-merge, or production
accuracy claim. Human review and broader authorized false-positive
validation remain outstanding.
