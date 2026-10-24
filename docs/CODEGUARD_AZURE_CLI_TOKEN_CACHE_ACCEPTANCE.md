# CodeGuard Azure CLI token-cache filename cues — Issue #5 partial acceptance

## Scope

Azure CLI may store cached authentication material in the conventional
`.azure/msal_token_cache.json` or legacy `.azure/accessTokens.json` files.
The local-only, Git-metadata-only `KLY-GIT-001` rule now flags these **exact
basenames** only when their immediate parent directory is `.azure`.
Nested home/profile directories and case variations are supported.

A filename match is a **possible-exposure review cue**, not evidence that a
valid token is present or that any Azure account was accessed. Findings use
high severity, possible confidence, a SHA-256 digest of the raw Git path, and
fixed/redacted evidence. No file content, token, account, path, or cloud API
response is included in a finding.

## Boundaries and safe handling

- Positive: `.azure/msal_token_cache.json`, `.azure/accessTokens.json`,
  `home/.azure/msal_token_cache.json`.
- Not this cue: `msal_token_cache.json` without a `.azure` parent,
  `.azure/other/msal_token_cache.json`, `.azure/azureProfile.json`,
  `.azure/config`, samples/templates and near-miss filenames.
- No generic JSON scanning, Azure profile parsing, cloud access, filesystem
  secret reading, credential validation, or token rotation is performed.
- A repository may intentionally contain a synthetic example using a real
  filename; review locally before concluding exposure. The scanner does not
  inspect Git history beyond tracked/staged filename inventories.
- Remediation: review locally, remove unintended tracked caches, inspect
  history, and follow the relevant provider's credential-revocation guidance
  only if an actual exposure is independently confirmed.

## Synthetic acceptance

`codeguard/tests/test_azure_cli_token_cache_paths.py` includes five tests:

1. Exact filenames, parent boundaries, nested directories, and case handling.
2. Near misses, samples, generic profiles, and unrelated files.
3. Regression coverage for existing Git artifact classifications.
4. Staged Git index after worktree deletion, deterministic SHA-256 identity,
   fixed evidence and redaction.
5. Deterministic CLI JSON, sample exclusion, staged-vs-tracked behavior and
   post-commit handling.

All fixtures are synthetic placeholders. No real Azure tokens or credentials
are used. This test corpus does **not** measure real-world false-positive or
false-negative rates.

## Validation commands

```sh
python -m unittest codeguard.tests.test_azure_cli_token_cache_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
klyvex scan --project . --format json
klyvex ci --project . --format json
```

Record actual GitHub Actions results on the PR head before marking CI green.

## Stack and release boundary

This partial Issue #5 checkpoint is stacked on PR #58 and all of its upstream
dependencies. It is not independently merge-ready until those PRs merge and
the stack is safely reconciled. Issue #5 remains open pending broader scanner
acceptance and independent validation. Do not use `Closes #5`, auto-merge,
approve, close issues, or enable experimental content rules by default.
