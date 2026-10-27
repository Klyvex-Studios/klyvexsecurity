# CodeGuard Helm OCI registry authentication filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 reports Git-tracked or staged paths whose final three components are exactly `helm/registry/config.json`, including the conventional `$XDG_CONFIG_HOME/helm/registry/config.json` and nested/case-variant paths. Helm's OCI registry login configuration may contain registry authentication material, but the filename is not proof of credentials, valid access, or a leak.

Classification is **medium severity / possible confidence**. The scanner is local-first, deterministic, and filename-only: it does not parse registry JSON, read worktree or Git-index file contents, contact OCI registries, or include raw Git paths in findings. Output contains SHA-256 hashes of path bytes; hashes of guessable paths do not provide anonymity.

## Synthetic acceptance checks

- Require the complete `helm/registry/config.json` suffix; conventional, nested and case-variant paths match.
- Generic `config.json`, `registry/config.json`, unrelated Helm directories, backup/sample/template/dist names and partial matches do not match this cue.
- Existing Docker `.docker/config.json` and containers-image `containers/auth.json` classifications remain unchanged.
- Staged index metadata remains detectable after the corresponding worktree file is removed. Repeated scanner and CLI output is deterministic and redacts raw paths and synthetic markers.
- `scan` and `staged` expose stable finding IDs. `ci` fails at a medium policy threshold and passes at high.
- After committing synthetic fixtures, staged-only findings disappear while tracked-path findings remain.
- Four synthetic regression tests use no real credentials or network access.

## False-positive / false-negative boundaries

A matching file may be empty, benign, or intentionally synthetic. Some Helm users employ nonstandard paths via `HELM_REGISTRY_CONFIG`, alternate credential helpers, or environment-specific locations; this rule does not claim to detect those. Ignored/untracked files, renamed files and credentials supplied through other channels are not covered. This is **not** a measured real-world false-positive rate. Human review and authorized-repository evaluation remain required before any public default-on claim.

## Reproduce

    python -m unittest codeguard.tests.test_helm_registry_auth_paths -v
    python -m unittest discover -s codeguard/tests -v
    python scripts/validate_schemas.py
    python -m codeguard scan --project . --format json

## Stack and review

Branched from PR #110 head `f4a952cb2386d91c41c9e7cc8b7358b80f39574b` and targets `phase3/codeguard-podman-registry-auth-paths-issue-5`. This change depends on PRs #17–#110 and is **not independently merge-ready**. This is a partial Issue #5 checkpoint; it does not close #5, authorize release, or claim credentials were leaked.
