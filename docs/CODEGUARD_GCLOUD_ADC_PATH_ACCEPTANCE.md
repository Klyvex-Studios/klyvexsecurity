# CodeGuard Google Cloud SDK ADC path — Issue #5 partial acceptance

## Scope

This bounded checkpoint extends the local-only, deterministic, metadata-only
`KLY-GIT-001` classifier with the exact immediate-parent/basename pair
`gcloud/application_default_credentials.json`. This includes the conventional
Unix `.config/gcloud/application_default_credentials.json` path, Windows-style
`gcloud/application_default_credentials.json` directories when represented in
Git's slash-separated paths, nested project directories, and case variants.

The Google Cloud SDK Application Default Credentials file can contain OAuth
refresh-token material. A filename match is **not** proof that credentials are
present or exposed. Findings retain **high severity / possible confidence**,
a SHA-256 digest of the Git path, and the fixed redacted pattern
`possible-gcloud-adc filename`. They do not include file contents, paths,
account identifiers, token values, or network responses.

## Boundaries

- Generic `application_default_credentials.json` without an immediate
  `gcloud` parent is not flagged as this cue.
- Template/sample/distribution files, near-miss names, other `gcloud` files,
  and deeper `gcloud/nested/application_default_credentials.json` paths are
  not flagged as this cue. A `.bak` variant may still match the pre-existing
  generic backup rule, not this ADC-specific rule.
- This is a **filename heuristic**, not a JSON parser, credential validator,
  cloud API client, account discovery mechanism, or runtime scanner.
- Staged scanning uses Git-index metadata, not working-tree content. No actual
  credentials, live cloud accounts, network calls, or external targets are used.
- No experimental/default-off content-scanning rules are enabled.

## Synthetic acceptance

`codeguard/tests/test_gcloud_adc_path.py` contains five test methods:

1. Exact root/nested and case-insensitive parent/basename matches.
2. Generic/sample/near-miss negative boundaries, including backup separation.
3. Regression boundaries for AWS, Kubernetes, Docker, and dotfile cues.
4. Staged Git-index detection after working-tree deletion, hashed-path metadata,
   high/possible classification, and redaction.
5. Deterministic CLI JSON, path/content privacy, and staged-only exclusion
   after committing synthetic fixtures.

These are controlled filename fixtures, not independent field data. Passing
them does not establish a real-world false-positive or false-negative rate.

## Validation

Run from repository root with Python 3.11+:

```sh
python -m unittest codeguard.tests.test_gcloud_adc_path -v
python -m unittest discover -s codeguard/tests -v
```

The pull-request workflow additionally validates shared JSON schemas and CLI
entry points on Python 3.11 and 3.13. Record the verified PR-head CI result
before claiming validation passed.

## Remaining Issue #5 work

Broader scanner coverage, representative safe/vulnerable corpus evaluation,
realistic false-positive/false-negative review, and safe upstream stacked-PR
reconciliation remain open. Do not close Issue #5 or claim release readiness.
Do not auto-merge, approve, or enable default-off rules.
