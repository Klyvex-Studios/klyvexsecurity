# CodeGuard Poetry auth.toml filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 recognizes Git-tracked or staged `pypoetry/auth.toml` files, including conventional `.config/pypoetry/auth.toml`, nested paths and case variants. Poetry can store HTTP basic authentication credentials or package-registry tokens in this file, but **the filename alone cannot prove a credential is present or usable**. The finding is **medium severity / possible confidence**.

The scanner uses Git filename metadata only. It never opens or parses TOML, reads the worktree or Git-index blob contents for this rule, invokes Poetry, contacts package indexes, or emits raw paths or credentials. It reports deterministic SHA-256 digests of original Git path bytes.

## Synthetic acceptance checks

- Exact `pypoetry/auth.toml` parent/basename boundaries, nested paths and case variants match.
- Root-level `auth.toml`, `poetry/auth.toml`, alternate parent/basename and sample/template/dist files do not receive this cue.
- Existing pip and npm credential-config classifications remain unchanged.
- Staged Git-index paths remain detectable after worktree deletion; repeated results and CLI JSON are deterministic and path/content-redacted.
- `scan` and `staged` retain expected finding IDs; `ci` medium/high thresholds behave as documented.
- Committing synthetic fixtures clears staged-only findings while retaining tracked findings.
- Four synthetic regression tests; no real credentials, unauthorized scans or external calls.

## False-positive / false-negative boundaries

Poetry's `auth.toml` may contain no credentials, harmless placeholders or deliberately synthetic data. Custom `POETRY_CONFIG_DIR` locations without the conventional `pypoetry` parent, renamed files, untracked/ignored files, and environment-only authentication are not covered by this specific filename cue. Generic artifact checks may independently classify other names. No real-world precision/recall claim is made. Representative authorized-repository false-positive measurement and critical/owner review remain prerequisites before public default-on release.

## Reproduce

```sh
python -m unittest codeguard.tests.test_poetry_auth_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Stack and review

This branch starts from PR #102 head `18815545bacbf416a32296c7c7bcd512d665db1a` and targets `phase3/codeguard-pip-index-config-paths-issue-5`. It depends on the upstream PR #17–#102 chain, is **not independently merge-ready**, and is only a partial Issue #5 checkpoint. No issue closure or release authorization is implied.
