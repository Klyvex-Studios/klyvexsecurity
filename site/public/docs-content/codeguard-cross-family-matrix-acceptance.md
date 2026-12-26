# CodeGuard cross-family synthetic classification matrix — partial Issue #5

## Purpose

This bounded checkpoint establishes a **repeatable synthetic boundary baseline**
for the existing `KLY-GIT-001` metadata-only filename heuristics. It exercises
28 candidate filenames across Git secrets, local credential stores, deployment
configuration, data exports, database artifacts, logs, Terraform, and developer
history files, plus 24 intentionally noncandidate names. These fixtures
are *not* a representative sample of real repositories.

A filename match remains a **possible** review cue, not proof of a credential,
sensitive content, a vulnerability, or actual exposure. A nonmatch is not proof
of safety. The test does not promote any rule to default-on.

## Acceptance

- All 28 synthetic candidate names classify with their expected high/medium/low
  severity, and all 24 synthetic noncandidate names remain outside the
  current filename heuristics.
- Repeated classifications return identical results.
- In an isolated temporary Git repository, four candidate and four benign
  filenames are staged with **synthetic marker content only**.
- Staged detection continues after a worktree file is removed, because the
  scanner reads the Git index, not a potentially different working-tree copy.
- The four candidate findings carry SHA-256 path identifiers and possible
  confidence. JSON CLI output is deterministic and does not disclose any
  original filename or synthetic content marker.
- After committing, staged-only findings disappear while tracked-path
  findings remain. Other scanner findings (for example ignore-policy advice)
  are excluded from the filename-specific count, not suppressed.

## How to run

```sh
python -m unittest codeguard.tests.test_git_path_cross_family_matrix -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Git is required for the integration test; its classification-only tests run
without Git. GitHub Actions tests Python 3.11 and 3.13.

## Interpretation and release gates

The matrix has **designed labels**, so counting its passing cases is not a
field-measured false-positive or false-negative rate. It deliberately omits
content semantics, unexpected filename conventions, ignored/untracked files,
framework-specific security rules, real credential validity, and adversarial
renaming. SHA-256 of a predictable path is pseudonymous, not anonymous.

Before claiming Issue #5 is complete or enabling filename/content rules for
public release, conduct an **authorized** and privacy-preserving repository
sample evaluation; document observed alert counts, manual adjudications,
false-positive and false-negative examples, rule versions, representative
performance, and coverage gaps. No real secrets, user data, or third-party
repositories are required for this synthetic checkpoint.

## Dependency

This PR is stacked directly on PR #114's exact head
`22fe09104702e332fd64820e34ca311a0aafd5ce`, targeting
`phase3/codeguard-nuget-user-config-paths-issue-5`. The upstream
PR chain #17–#114 remains subject to review and merge/reconciliation.
This checkpoint does not close Issue #5 and is not independently merge-ready.
No auto-merge, review approval, production scan, or default-rule enablement.
