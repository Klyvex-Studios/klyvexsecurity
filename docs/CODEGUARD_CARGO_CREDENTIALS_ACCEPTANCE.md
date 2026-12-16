# CodeGuard Cargo registry credentials filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 flags Git-tracked or staged exact `.cargo/credentials` and `.cargo/credentials.toml` paths, including nested and case-variant paths. Cargo may store registry authentication tokens in these files. A filename match is **high severity / possible confidence**, not confirmation that a token exists, is valid, or has been exposed.

The rule examines only Git filename metadata. It never opens Cargo TOML, Git-index blobs, worktree file contents or credentials, runs Cargo, or makes network requests. Reports contain deterministic SHA-256 hashes of original Git path bytes, not raw paths.

## Synthetic acceptance checks

- Conventional `.cargo/credentials` and `.cargo/credentials.toml` exact immediate-parent/basename boundaries, nested paths and case variants match.
- Generic `credentials`/`credentials.toml`, `cargo/credentials.toml`, alternate extensions, backups, and sample/template/dist names do not receive this Cargo cue.
- Existing Poetry and Docker credential-config classifiers retain their behavior.
- Staged Git-index paths are detected after deleting a worktree file; repeated results and CLI JSON are deterministic and redact original paths and synthetic marker content.
- `scan` and `staged` preserve stable finding IDs; `ci` fails at the high threshold and passes at the critical threshold.
- After committing synthetic fixtures, staged-only findings clear while tracked findings remain.
- Four regression tests use only synthetic data, without real credentials or external requests.

## False-positive / false-negative boundaries

A conventional Cargo credentials file may contain placeholder or unusable tokens, and an application may obtain credentials through environment variables, alternate CARGO_HOME directories, credential providers, or other paths. This check covers only matching tracked/staged Git filenames, not ignored/untracked files or credential values in arbitrary files. A match is a **review cue**, not proof of compromise. Synthetic tests establish regression behavior, not real-world precision/recall. Authorized-repository false-positive measurement and human/critical review remain required before public default-on release.

## Reproduce

    python -m unittest codeguard.tests.test_cargo_credentials_paths -v
    python -m unittest discover -s codeguard/tests -v
    python scripts/validate_schemas.py
    python -m codeguard scan --project . --format json

## Stack and review

This branch starts from PR #104 head `2d228b789fbb3ffc43e8d4d06f76d3ba389b2cb2` and targets `phase3/codeguard-bundler-config-path-issue-5`. It depends on PRs #17–#104 and is not independently merge-ready. This is a partial Issue #5 checkpoint only; no issue closure or release authorization is implied.
