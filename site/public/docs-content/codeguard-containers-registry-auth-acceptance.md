# CodeGuard containers registry authentication filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 reports Git-tracked or staged paths whose immediate parent is exactly `containers` and whose basename is exactly `auth.json`, including nested and case-variant paths. Conventional locations for containers-image registry authentication include `$XDG_RUNTIME_DIR/containers/auth.json` and `$XDG_CONFIG_HOME/containers/auth.json`, used by tools such as Podman, Buildah and Skopeo. A matched filename **may** hold registry login material, but can also be harmless or synthetic.

This is **medium severity / possible confidence**, not confirmed secret exposure. Detection is local-first, deterministic and filename-only: no JSON parsing, Git-index blob reads, worktree content inspection, registry requests or raw Git-path output. Findings contain SHA-256 hashes of path bytes; hashes of guessable paths do not provide anonymity.

## Synthetic acceptance checks

- Exact immediate `containers/auth.json` paths match, including `.config/containers/auth.json`, nested locations and case variants.
- Generic `auth.json`, unrelated parents, backup and sample/template/dist suffixes, and near misses do not match this cue.
- Existing Docker `.docker/config.json` and Composer `.composer/auth.json` classifications remain unchanged.
- Staged index metadata remains detectable even if the staged file is deleted from the worktree. Repeated scanner output and CLI JSON are deterministic, redact raw paths and exclude synthetic fixture markers.
- `scan` and `staged` preserve stable IDs; `ci` fails at a medium threshold and passes at high.
- Committing synthetic fixtures clears staged-only findings but retains tracked-path findings.
- Four synthetic regression tests use no actual credentials, network access or external registry.

## False-positive and false-negative boundaries

An auth.json file may be empty, a public test fixture, or an innocuous configuration. Filename-only matching cannot determine its contents. A project may legitimately track a file named `containers/auth.json`; this is a review cue, not an accusation. Nonstandard auth locations, renamed files, ignored/untracked paths and credentials passed through environment variables are not covered by this cue. It is **not** a real-world false-positive-rate measurement. Authorized-repository evaluation and human security review remain required before any public default-on claim.

## Reproduce

    python -m unittest codeguard.tests.test_containers_registry_auth_paths -v
    python -m unittest discover -s codeguard/tests -v
    python scripts/validate_schemas.py
    python -m codeguard scan --project . --format json

## Stack and review

This branch starts from PR #109 head `092889012111c8866f239fc2a6b3b7ecd9d6b06d` and targets `phase3/codeguard-composer-auth-paths-issue-5`. It depends on PRs #17–#109 and is **not independently merge-ready**. This is a partial Issue #5 checkpoint and does not close #5, authorize release, or claim credentials were leaked.
