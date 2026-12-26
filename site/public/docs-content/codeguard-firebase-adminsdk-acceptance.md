# Firebase Admin SDK downloaded key filenames — Issue #5 partial acceptance

## Scope and boundary

The local-only deterministic `KLY-GIT-001` Git filename classifier now
recognizes a **conventional downloaded Firebase Admin SDK service-account JSON
key name**, such as `demo-project-firebase-adminsdk-a1b2c-0123456789ab.json`.
The shape requires a project prefix, literal `-firebase-adminsdk-`, a
five-character alphanumeric identifier, and a ten-or-more-character hexadecimal
suffix. It is deliberately conservative, not an exhaustive service-account
credential detector.

Findings are **high severity / possible confidence**. A filename match does
not establish the presence of a valid private key, unprotected contents,
unauthorized exposure, or compromise. No file contents or credentials are read.
Only tracked/staged Git metadata is inspected; the output contains a fixed
redacted message and SHA-256 digest of the path, not the path itself.

## False positives and blind spots

- Exact conventional names, case variants, and nested paths are review cues.
- Ordinary `firebase-config.json`, truncated/malformed names, and explicit
  sample/fixture project prefixes are not classified by this addition.
- Nonstandard service-account filenames, old unreachable/history-only blobs,
  untracked files, and renamed credentials are not detected.
- A real key could be given a sample/fixture filename, so these exclusions
  trade coverage for fewer false positives.
- Filename hashes can be guessed; do not treat them as anonymous.
- Inspect flagged artifacts locally and follow authorized credential revocation
  and Git-history remediation procedures when exposure is confirmed.

## Synthetic acceptance

Four tests cover positive and negative filename boundaries, staged Git-index
behavior after worktree deletion, deterministic/redacted CLI output and CI
thresholds, and committed-versus-newly-staged behavior. All fixtures are
synthetic. No real service-account JSON or network calls are used.

```sh
python -m unittest codeguard.tests.test_firebase_adminsdk_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and review

Stacked directly on PR #71 head `5d8420712a024760dc48ae79d2bee3a814dea170`;
base branch `phase3/codeguard-openssh-security-key-paths-issue-5`. PR #71
depends on #70 and upstream PRs #17–#69. Review only the three-file diff
against #71. This is **not independently merge-ready** until upstream PRs
land and the stack is reconciled.

Partial Issue #5 only; no `Closes #5`, approval, merge, issue closure or
release. Real-world false-positive rates have not been measured.
