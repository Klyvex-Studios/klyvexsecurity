# CodeGuard exact Docker CLI config path — Issue #5 partial acceptance

## Purpose and scope

This checkpoint extends the existing local-first, deterministic, metadata-only
KLY-GIT-001 rule to identify a Git-tracked or staged filename with the exact
immediate-parent/basename pair .docker/config.json (case-insensitive, including
nested project paths). Docker CLI configuration files **may** contain inline
registry authentication material or references to a credential helper. A
filename alone does **not** establish that any credential exists or is exposed.

A match is reported with **high severity** and **possible confidence**. The
finding contains a SHA-256 digest of the Git path and the fixed pattern
'possible-docker-registry-config filename'; it never emits the filename,
file contents, registry host, token, or credential.

## Boundaries and non-goals

- Do not classify generic config.json, docker/config.json, nested
  .docker/subdir/config.json, or unrelated configuration names as this cue.
- Template/sample files and near-miss names do not receive this classification.
  Other established generic backup classifications remain unchanged.
- This is a filename heuristic, not a Docker configuration parser, credential
  validator, runtime monitor, or filesystem/network scanner.
- Do not read the working tree to decide whether a staged Git-index entry
  matches; staged findings come from Git metadata.
- No real registry access, actual secrets, cloud credentials, or external
  security targets are involved.
- No experimental content-scanning rule is enabled by this change.

## Synthetic acceptance cases

The five test methods in codeguard/tests/test_docker_config_path.py cover:

1. Exact root, nested and case-insensitive .docker/config.json matching.
2. Negative generic/template/near-miss filenames and backup rule separation.
3. Regression boundaries for existing AWS, Kubernetes and dotfile cues.
4. Git-index staged entry detection even after working-tree deletion, with
   severity, confidence, hashed path and redacted output assertions.
5. Deterministic CLI JSON output, content/path privacy, and staged-only
   exclusion after the synthetic fixture is committed.


## Synthetic false-positive / false-negative corpus (follow-up acceptance)

`codeguard/tests/test_docker_path_corpus.py` adds a **38-path synthetic
classification corpus** specifically for the exact Docker CLI config cue:
10 expected filename matches (root, nested, case variations) and 28 expected
non-matches (generic configuration names, samples, near misses, backup variants
and nested directories). The test asserts this exact confusion matrix:

| | Expected cue | Expected no cue |
|---|---:|---:|
| Classified as Docker cue | TP 10 | FP 0 |
| Not classified as Docker cue | FN 0 | TN 28 |

**Fixture-specific** false-positive rate = 0/28 and false-negative rate = 0/10
*when the test passes*. These labels describe a filename convention, **not**
whether the underlying files contain credentials. Some negative filenames may
still trigger a separate generic backup rule; the corpus tests only the
Docker-specific classification. This hand-curated corpus is not an independent
field prevalence estimate, cannot establish a real-world false-positive rate,
and does not authorize a default-on content detector or claim Issue #5 complete.

Run `python -m unittest codeguard.tests.test_docker_path_corpus -v` and the
full suite. Record the verified workflow result in PR #53 before treating
this follow-up acceptance as passing.

## Validation commands

Run from the repository root with Python 3.11+:

    python -m unittest codeguard.tests.test_docker_config_path -v
    python -m unittest codeguard.tests.test_docker_path_corpus -v
    python -m unittest discover -s codeguard/tests -v

The pull-request GitHub Actions workflow also checks shared JSON schemas and
CLI entry points on Python 3.11 and 3.13. Record the final PR-head workflow
result in the PR description; do not mark it passed before verification.

## Remaining Issue #5 work

This is a bounded **partial** checkpoint. Broader scanner coverage, corpus-level
false-positive/false-negative measurements, acceptance sign-off, and safe
reconciliation of the stacked PR chain remain open. No 'Closes #5' claim,
automatic approval, merge, issue closure, or release-readiness assertion.
