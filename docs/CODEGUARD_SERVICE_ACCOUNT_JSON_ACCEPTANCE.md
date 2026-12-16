# Conservative service-account JSON filename cues — Issue #5 (partial)

## Scope and dependency

This bounded checkpoint extends the **metadata-only** `KLY-GIT-001` filename
scanner with narrowly defined possible cloud service-account key filenames.
It is stacked on PR #42 (`phase3/codeguard-private-pem-filenames-issue-5`).
Upstream PRs #17–#42 must land and be reconciled before this PR is
independently merge-ready. Review the diff against PR #42, **not main**.
Issue #5 remains open.

## Behavior and limitations

- Match `.json` basenames containing adjacent whole `service` and `account`
  tokens separated by dot, underscore or hyphen. Other tokens must be
  restricted to `key`, `credential(s)`, `gcp`, `google`, `firebase`,
  `prod`, `production` or `live`. Matching is case-insensitive.
- Exclude example/sample/test/fixture/mock/dummy/template filenames,
  generic service-account documentation, configuration and schemas.
  `serviceaccount.json`, unrelated `.json`, and `.jsonl` are out of scope.
- Findings are **possible** filename indicators, not evidence that a file
  contains an actual credential. No JSON contents are parsed or inspected.
- Keep `KLY-GIT-001` and existing severity policy; no new rule is enabled.
  Report only a generic classification and SHA-256 path digest, not the
  filename, file bytes, token or private key. A path digest is not a
  cryptographic privacy guarantee against guessing.
- This extends the existing metadata heuristic; no network, cloud API,
  runtime monitoring, credential verification, or automatic enforcement.
  Real-world false-positive measurements remain a separate Issue #10 gate.

## Synthetic acceptance

- [x] Exact and narrowly prefixed/suffixed service-account JSON names match.
- [x] Documentation/configuration, sample, public, and ambiguous names do not.
- [x] Isolated Git index fixtures exercise tracked and staged paths,
      deterministic output, worktree isolation and secret/path redaction.
- [x] Prior implementation head `ce5b4fd4` passed GitHub Actions run #40026354932 on Python 3.11 and 3.13 (schema validation, CodeGuard unit suite, CLI checks).
- [x] Additional synthetic regression: committed filename stays out of staged-only findings even after an unstaged worktree edit; full scan still identifies it.
- [x] Follow-up code/test head `374a56d3` passed GitHub Actions #40036670375 on Python 3.11 and 3.13 (schema validation, full CodeGuard CLI unit tests, CLI checks).
- [ ] Human review and upstream reconciliation remain pending.

## Validation

```sh
python scripts/validate_schemas.py
python -m unittest discover -s codeguard/tests -v
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
python -m codeguard ci --project . --format json
```

The follow-up remains stacked on PR #42 and must be reconciled after upstream changes.
No claim of real-world precision, independent merge readiness, or
production-safe secret detection is made.
