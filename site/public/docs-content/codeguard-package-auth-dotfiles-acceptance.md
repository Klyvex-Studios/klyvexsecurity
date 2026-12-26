# CodeGuard package-manager auth dotfiles — Issue #5 partial acceptance

## Purpose and bounded scope

Extend the existing deterministic, local-only, metadata-only `KLY-GIT-001`
classifier to recognize **exact** `.npmrc` and `.pypirc` basenames, at
repository root or in nested directories. These configuration files **can**
contain registry or publishing credentials, but many contain only harmless
settings. A filename is a review cue, **not evidence of an exposed token**.

Use the existing `high` severity / `possible` confidence classification
and fixed `possible-credential-dotfile filename` pattern. Findings include
a SHA-256 digest of the Git pathname, never the pathname or file contents.
This checkpoint does not inspect npm/PyPI configuration values or contact
any package registry.

## Deliberate false-positive boundaries

- Match `.npmrc` and `.pypirc` exactly, case-insensitively, including nested
  paths. Do not match generic `npmrc`, `pypirc`, `pip.conf`, `npm.rc`,
  or near-miss basenames.
- Existing `.example`, `.sample`, `.template` and `.dist` suffixes remain
  excluded. Other suffixes, including `.bak`, may independently match
  existing generic backup logic, but **not** the exact dotfile cue.
- Existing `.netrc`, `_netrc`, `.pgpass`, AWS, Kubernetes, Docker and
  Google Cloud path cues must retain their original classification.
- Do not assume all tracked `.npmrc` or `.pypirc` files are dangerous.
  A developer must review the actual local file before taking action.

## Synthetic acceptance

`codeguard/tests/test_package_auth_dotfiles.py` contains five methods:

1. Positive root/nested/case-variant filename matches.
2. Negative template, near-miss, unrelated configuration and backup boundaries.
3. Regression boundaries for existing credential and cloud-path cues.
4. Staged Git-index detection despite worktree deletion, SHA-256 identity,
   deterministic high/possible classification, and output redaction.
5. Deterministic CLI JSON and post-commit staged-only exclusion while tracked
   files remain discoverable.

Only placeholder contents and local temporary Git repositories are used.
No real credentials, registry accounts, network requests, or external
security targets are involved.

## Validation

Run from the repository root:

```sh
python -m unittest codeguard.tests.test_package_auth_dotfiles -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
```

The PR workflow should also verify CLI entry points on Python 3.11 and 3.13.
Record actual CI results before marking acceptance complete.

## Outstanding Issue #5 work

The broader Issue #5 acceptance criteria, representative independent
false-positive/false-negative validation, upstream stacked-PR reconciliation
and human review remain open. Do not close Issue #5, auto-merge, approve
reviews, or enable default-off content heuristics.
