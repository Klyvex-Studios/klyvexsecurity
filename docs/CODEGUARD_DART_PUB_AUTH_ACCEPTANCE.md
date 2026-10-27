# CodeGuard Dart pub authentication filenames — partial Issue #5

## Scope and source

KLY-GIT-001 recognizes Git-tracked or staged paths with either of these exact trailing components:

- `dart/pub-credentials.json`: the current platform-specific Dart pub publishing-authentication configuration filename (Linux, macOS and Windows use different parent directories).
- `.pub-cache/credentials.json`: the legacy pub credential location used through Dart 2.14.

Official reference: [Dart pub troubleshooting — credentials and pre-2.15 version note](https://dart.dev/tools/pub/troubleshoot). Pub cache layouts and `PUB_CACHE` overrides can vary; the filename matcher deliberately does not guess arbitrary custom directories.

The classification is **high severity / possible confidence**, a Git-path review cue only. The scanner does not read Git blobs, parse JSON, verify tokens, contact pub.dev, or include raw paths or credential material in findings. A filename match is **not** proof that a token exists, is valid, or has leaked. Finding metadata contains a SHA-256 hash of raw path bytes; hashes of guessable paths are not anonymous.

## Synthetic acceptance checks

- Exact modern and legacy parent/basename pairs match, including nested directories and case variants.
- Generic `credentials.json`, `pub-credentials.json`, unrelated parents, backup/sample/template suffixes and partial names do not match this cue.
- Existing Helm OCI registry and Cargo credential classifications remain unchanged.
- Staged index entries remain detectable after worktree deletion. Repeated scanner/CLI results are deterministic and redact synthetic file markers and raw paths.
- `scan` and `staged` expose stable SHA-256-derived IDs. `ci` fails at the high threshold and passes at critical.
- After committing the synthetic fixtures, staged-only findings disappear while tracked findings remain.
- Four synthetic tests require only local Git; no real credentials, remote services, or network traffic.

## False-positive and false-negative review

The files may be empty, benign, expired, or synthetic. A conventional Dart pub auth file may also contain real credentials; filename metadata alone cannot distinguish these cases. Custom `PUB_CACHE` layouts, renamed credentials, environment-provided tokens, ignored/untracked files and nonstandard locations are not covered. The tests verify filename boundaries, **not a measured real-world false-positive rate**. Authorized-repository evaluation and review are still required before a public default-on claim.

## Reproduce

    python -m unittest codeguard.tests.test_dart_pub_credential_paths -v
    python -m unittest discover -s codeguard/tests -v
    python scripts/validate_schemas.py
    python -m codeguard scan --project . --format json

## Dependency and release boundary

Stacked from PR #111 head `615abde621f7100079f815200669dc57e361d1fa`, targeting `phase3/codeguard-helm-registry-auth-paths-issue-5`. Depends on PRs #17–#111 and is **not independently merge-ready**. This is one bounded partial Issue #5 checkpoint. It does not close #5, approve any upstream PR, or authorize a release.
