# CodeGuard Maven user-settings filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 flags Git-tracked or staged paths with the exact immediate parent `.m2` and basename `settings.xml` or `settings-security.xml`, including nested and case-variant paths. Maven's conventional user settings may contain server credentials; settings-security may hold encrypted master-password material. This is **medium severity / possible confidence** filename evidence, not confirmation of an exposed credential, plaintext password, or vulnerable application.

The check consumes only Git filename metadata. It does not read XML, worktree files, Git-index blobs, credentials, or network resources. Findings contain deterministic SHA-256 digests of original Git path bytes instead of raw paths. Hashes can be guessed for known filenames and are not a privacy guarantee.

## Synthetic acceptance checks

- Exact `.m2/settings.xml` and `.m2/settings-security.xml`, nested and case variants, classify as medium/possible.
- Generic `settings.xml`, non-`.m2` parents, extra directory levels, near-miss names, backup, example, sample, template, and dist filenames do not receive this Maven-specific cue.
- Existing RubyGems and Cargo credential path classifications remain unchanged.
- Staged Git-index filenames remain detectable after deletion of the worktree file; repeated scanner results and CLI JSON are deterministic and redact original paths and synthetic marker content.
- `scan` and `staged` preserve stable finding IDs; `ci` fails at the medium threshold and passes at the high threshold.
- Committing synthetic files clears staged-only findings while tracked findings remain.
- Four regression tests use only synthetic data, with no real credentials or network calls.

## False-positive and false-negative boundaries

Many legitimate Maven projects track non-secret settings files. A user settings file may be harmless or contain encrypted credentials; filename metadata alone cannot determine whether any secret is present. Alternate settings locations (including `-s` and `-gs` overrides), environment variables, CI secrets, or credential-bearing files outside these exact conventional paths are not covered by this cue. Ignored/untracked paths are outside this Git filename check. This is a review cue, **not** a measured real-world false-positive rate. Authorized-repository precision review and human/critical review remain prerequisites for public default-on release.

## Reproduce

    python -m unittest codeguard.tests.test_maven_settings_paths -v
    python -m unittest discover -s codeguard/tests -v
    python scripts/validate_schemas.py
    python -m codeguard scan --project . --format json

## Stack and review

This branch starts from PR #106 head `9349be6a0d5b59b920a79850749c86af00bafd25` and targets `phase3/codeguard-rubygems-credentials-paths-issue-5`. It depends on PRs #17–#106 and is not independently merge-ready. This is a partial Issue #5 checkpoint only; it does not close the issue or authorize release.
