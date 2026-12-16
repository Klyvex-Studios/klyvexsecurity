# CodeGuard Git credential-store filename cue — Issue #5 partial acceptance

## Security scope

The local metadata-only `KLY-GIT-001` scanner flags the exact
`.git-credentials` basename anywhere in the tracked/staged Git inventory.
Git's credential-store helper can persist credential-bearing URLs in plaintext.
The filename alone does **not** prove that the file contains a valid credential,
that Git uses this helper, or that the contents have been exposed.

This is a **high severity / possible confidence** review cue, not a confirmed
secret finding. The scanner never opens the file, prints its path, emits a
credential, contacts a host, or changes Git configuration. Output contains
a SHA-256 identifier of the raw Git path, fixed classification text, and
redacted/constant evidence. No automatic deletion or rotation occurs.

## Exact-match boundaries

- Accept `.git-credentials` at the repository root or under any subdirectory,
  with the existing case-insensitive filename classifier.
- Do not apply this cue to `git-credentials`, `.git-credential`,
  `.git-credentialsx`, `.git-credentials.json`, or template/sample variants.
- `.git-credentials.bak` may match the *existing* generic backup rule; it
  must not be misclassified as the exact credential-store filename cue.
- Preserve existing npm, PyPI, netrc, AWS, Kubernetes, Docker, Google Cloud,
  GitHub CLI, dotenv and export classifications unchanged.
- Filename-only findings cannot distinguish genuine secrets from empty,
  synthetic, or intentionally safe files. Local human inspection is necessary.

## Five synthetic regression tests

`codeguard/tests/test_git_credential_store_paths.py` covers:

1. Root/nested/case-variant positive classification.
2. Samples, near misses, unrelated filenames, and backup suffix boundaries.
3. Regression checks for ten existing credential/artifact classifications.
4. Local staged Git-index detection after deleting the worktree copy,
   SHA-256 path identity, possible confidence, and output redaction.
5. Deterministic CLI JSON, sample exclusion, staged output, and the
   distinction between committed tracked files and an empty staged index.

All Git integration fixtures use temporary repositories and synthetic
non-secret placeholder strings; no external targets or live credentials.

## Validation commands

Run from the repository root:

```sh
python -m unittest codeguard.tests.test_git_credential_store_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
```

The GitHub Actions PR workflow also checks the CLI entry points on Python
3.11 and 3.13. Record the actual PR-head result before claiming validation.
Synthetic test success does not quantify real-world false positives or
false negatives.

## Dependency and remaining acceptance

This is a bounded Issue #5 extension stacked on PR #56, not a standalone
merge candidate. Upstream PRs #17–#56 must be merged/reconciled safely.
Issue #5 still needs comprehensive scanner acceptance, independent
false-positive/negative evaluation, and owner review. Do not enable
default-off content heuristics, auto-merge, approve PRs, close issues,
scan external repositories, or claim production readiness.
