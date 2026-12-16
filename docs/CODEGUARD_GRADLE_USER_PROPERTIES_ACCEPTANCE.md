# CodeGuard Gradle user-home properties filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 reports Git-tracked or staged paths whose immediate parent is exactly `.gradle` and whose basename is exactly `gradle.properties`, including nested and case-variant paths. Gradle user-home properties may hold private repository credentials or signing configuration. A project-root `gradle.properties` is often intentionally committed and **is not classified by this Gradle-specific cue**.

This is **medium severity / possible confidence** filename evidence, not confirmation of a secret, usable credential, or vulnerable project. The scanner consumes only Git path metadata: it does not read Gradle properties, Git-index blobs, worktree contents, or network resources. Findings use deterministic SHA-256 path hashes rather than raw paths; hashes of guessable filenames do not provide anonymity.

## Synthetic acceptance checks

- Exact `.gradle/gradle.properties` immediate-parent/basename, nested locations, and case variants match.
- Project-root `gradle.properties`, generic `gradle/` folders, near misses, extra directory levels, and sample/example/template/dist/backup suffixes do not match this cue.
- Existing Maven and Bundler classifications are unchanged.
- Staged index metadata remains detectable after deleting a staged file from the worktree. Repeated scanner results and CLI JSON are deterministic, with original paths and synthetic fixture markers absent.
- `scan` and `staged` preserve stable IDs; `ci` fails at medium and passes at high policy threshold.
- Committing the synthetic fixtures clears staged-only results while tracked-file results remain.
- Four tests use only synthetic data; no actual credentials or external services.

## False-positive and false-negative boundaries

A user-home Gradle properties file can be entirely harmless, or its sensitive values may be supplied by environment variables. This metadata-only cue does not distinguish those cases. Alternate `GRADLE_USER_HOME` locations without the conventional `.gradle` parent, project-level `gradle.properties`, init scripts, environment/CI secrets, untracked/ignored files, and contents of renamed files are not covered by this Gradle-specific rule. This is not a measured real-world precision estimate. Authorized-repository false-positive measurement and review remain required before public default-on release.

## Reproduce

    python -m unittest codeguard.tests.test_gradle_user_properties_paths -v
    python -m unittest discover -s codeguard/tests -v
    python scripts/validate_schemas.py
    python -m codeguard scan --project . --format json

## Stack and review

This branch starts from PR #107 head `60415b508c1e08e144770734225f14a84a990824` and targets `phase3/codeguard-maven-settings-paths-issue-5`. It depends on PRs #17–#107 and is **not independently merge-ready**. This is a partial Issue #5 checkpoint, not completion or authorization to release.
