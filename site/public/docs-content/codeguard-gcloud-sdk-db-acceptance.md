# CodeGuard Cloud SDK credential DB filenames — Issue #5 partial acceptance

## Scope and security boundary

The metadata-only `KLY-GIT-001` scanner flags Git-tracked or staged
`gcloud/credentials.db` and `gcloud/access_tokens.db` with the immediate
`gcloud` parent, including conventional nested `.config/gcloud` paths.
Google Cloud SDK credential stores and access-token caches may contain
authentication material. A filename alone does **not** prove that the file
contains valid credentials, that the SDK is installed, or that a leak occurred.

These are **high-severity / possible-confidence** review cues. The scanner
does not open SQLite files, inspect tokens, call Google APIs, make network
requests, or enable experimental content rules. Finding evidence remains
fixed and redacted; the SHA-256 of the Git path is emitted for deterministic
identity, but a path hash is not immune to dictionary guessing.

## Synthetic fixtures and boundaries

Five regression tests in
`codeguard/tests/test_gcloud_sdk_credential_db_paths.py` cover:

1. Exact immediate-parent matches at root and nested locations, with case variants.
2. Negative cases for unrelated databases, near-misses, and sample/template suffixes.
3. Existing AWS, Docker, Azure, Vault, Terraform and Google ADC classifications,
   including unchanged **medium** severity for generic `*.db` filenames.
4. Staged index detection after the worktree file is removed, with fixed evidence,
   deterministic SHA-256 path identity, and no path/content disclosure.
5. Deterministic CLI JSON, sample exclusion, staged versus committed behavior,
   and absence of synthetic placeholder content in output.

All fixtures contain placeholders, never credentials. This synthetic suite is
not a measured real-world false-positive or false-negative rate.

## Validation

Run locally or inspect GitHub Actions on Python 3.11 and 3.13:

```sh
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
```

Record actual CI results in the PR only after the checks complete. Do not
claim a passing suite or release readiness based on this document alone.

## Safe remediation and stack

Review flagged paths locally. If genuine credentials were committed, remove
unintended tracked material, inspect Git history and rotate/revoke exposed
credentials through authorized procedures. Never paste credential data into
GitHub, CI logs, issues or external scanners.

This is a **partial** Issue #5 checkpoint, stacked on PR #60
(`phase3/codeguard-vault-cli-token-path-issue-5`). PRs #17–#60 remain
upstream prerequisites; review only the scoped three-file diff. The downstream
PR is not independently merge-ready until upstream changes land and the
branch stack is safely reconciled. No automatic merge, approval, issue closure,
or experimental scanner enablement.
