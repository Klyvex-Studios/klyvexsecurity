# CodeGuard NuGet user-level configuration paths — partial Issue #5

## Scope and authoritative source

KLY-GIT-001 recognizes Git-tracked or staged paths with the exact conventional user-wide NuGet configuration suffixes:

- Windows: `AppData/Roaming/NuGet/NuGet.Config` (corresponding to `%AppData%\NuGet\NuGet.Config`).
- macOS/Linux (.NET CLI): `.nuget/NuGet/NuGet.Config`.
- macOS/Linux (other NuGet/Mono tooling): `.config/NuGet/NuGet.Config`.

Nested copies and case variants are recognized. The official NuGet documentation distinguishes these user-wide locations from intentionally versioned **solution-level** `NuGet.Config` files:
https://learn.microsoft.com/en-us/nuget/consume-packages/configuring-nuget-behavior/

NuGet config may include package-source authentication, but a filename match is **medium severity / possible confidence** only. It does **not** prove credentials are present, valid, plaintext or exposed. No XML, Git blob, worktree content, package source, or network endpoint is read. Finding metadata contains SHA-256 of the original Git path bytes, not the path itself. Predictable path hashes are not anonymous.

## Synthetic acceptance

- Match all three documented user-home suffixes, nested paths and case variants.
- Do not match ordinary solution-level `NuGet.Config`, `NuGet/NuGet.Config`, `.nuget/NuGet.Config`, unrelated parents, additional path components, backups or sample/template files.
- Preserve existing GitHub CLI and GitLab CLI classifications.
- Staged index detection works after a fixture's worktree file is deleted.
- Deterministic IDs, stable output, SHA-256-path redaction, and no raw paths or synthetic marker in JSON/stderr.
- `scan` and `staged` surface findings; `ci` fails at medium and passes at high.
- After committing synthetic fixtures, staged-only findings disappear while tracked findings remain.

## False-positive/negative and security limits

These files often contain only benign package-source settings. The rule is a filename-only review cue, not a secret-content detector; default-on/public severity promotion requires authorized-repository false-positive measurement and human review. Nonstandard NuGet config locations, renamed files, untracked/ignored paths, environment-injected credentials, Windows backslash characters inside literal Git filenames, and config contents are outside this rule. The generic solution-level filename is excluded intentionally to avoid high-volume false positives.

## Reproduce

```sh
python -m unittest codeguard.tests.test_nuget_user_config_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Stack and release boundary

One bounded partial Issue #5 checkpoint. Branch from PR #113 head `e636b1ae1d2bc0cf8c7646bfb931b236fd4c9bf2` and target its head branch. PR #113 depends on PRs #17–#112. This change is not independently merge-ready, does not close Issue #5, and does not authorize approval, merge, release or real credential use.
