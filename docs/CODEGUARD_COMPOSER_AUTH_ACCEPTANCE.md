# CodeGuard Composer authentication filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 reports Git-tracked or staged paths whose immediate parent is exactly `.composer` or `composer` and basename is exactly `auth.json`, including nested and case-variant paths. These are conventional Composer authentication configuration locations under `COMPOSER_HOME` (including legacy `~/.composer`, XDG `~/.config/composer`, and Windows Composer directories). Such files **may** contain registry HTTP basic or OAuth credentials.

This is **medium severity / possible confidence** filename metadata, not proof of a secret, working token, or vulnerability. The scanner does not open JSON, read Git-index blobs or worktree contents, contact registries, or emit raw Git paths. Findings use deterministic SHA-256 path hashes, which are not anonymity guarantees for guessable filenames.

## Synthetic acceptance checks

- Exact immediate `.composer/auth.json` and `composer/auth.json` paths match, including nested directories and case variants.
- Generic `auth.json`, unrelated parents, near misses, backup suffixes, and sample/example/template/dist names do not match this cue.
- Existing Gradle and Maven filename classifications remain unchanged.
- Git-staged index metadata is still detected when a staged file is removed from the worktree. Scanner findings and CLI JSON remain deterministic and redact raw paths and synthetic fixture markers.
- `scan` and `staged` preserve stable finding IDs; `ci` fails at a medium threshold but passes at high.
- Committing the synthetic fixture paths clears staged-only findings while retaining tracked-file findings.
- Four synthetic tests use no real credentials, network access, or external services.

## False-positive and false-negative boundaries

A Composer auth file can be empty, intentionally synthetic, or otherwise harmless; filename-only review cannot distinguish those cases. Nonconventional `COMPOSER_HOME` paths, renamed files, ignored/untracked files, environment-injected credentials, and other package managers are outside this specific cue. It is not a real-world precision measurement. Authorized-repository false-positive evaluation and security review remain required before any public default-on claim.

## Reproduce

    python -m unittest codeguard.tests.test_composer_auth_paths -v
    python -m unittest discover -s codeguard/tests -v
    python scripts/validate_schemas.py
    python -m codeguard scan --project . --format json

## Stack and review

This branch starts from PR #108 head `45664e3b3526c2349d8f057cccafd9837dffbc69` and targets `phase3/codeguard-gradle-user-properties-paths-issue-5`. It depends on PRs #17–#108 and is **not independently merge-ready**. This is a partial Issue #5 checkpoint; it does not close #5 or authorize a release.
