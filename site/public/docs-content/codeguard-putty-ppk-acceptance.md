# CodeGuard PuTTY private-key filename cue — Issue #5 partial acceptance

## Scope and security boundary

This checkpoint adds a conservative Git **filename-only** review cue for PuTTY
private-key files with a nonempty basename ending in `.ppk` (case-insensitive).
A PuTTY private-key file can hold private key material. A match is **not proof**
that the file contains a valid key, lacks passphrase protection, is accessible
to an attacker, or represents a confirmed credential leak.

The existing `KLY-GIT-001` finding remains **high severity / possible
confidence**, with a fixed, redacted description and a SHA-256 identifier of
the raw Git path bytes. Neither filename, file contents, credential values,
nor local filesystem paths are emitted. No file is opened, decrypted, or
executed, and no network activity is introduced.

## Boundaries and remediation

- Recognizes `deploy.ppk`, nested `keys/deploy.ppk`, and uppercase `.PPK`.
- Does not match a bare `.ppk`, `deploy.ppkx`, or `deploy.ppk.txt`.
- Existing `.example`, `.sample`, `.template`, and `.dist` suffix
  suppression remains in force. A sample-named file might still contain
  a real secret; filename heuristics cannot certify safety.
- Only Git tracked/staged filename metadata is covered. Untracked files,
  renamed keys without this extension, historical revisions, and key
  contents are outside this rule's scope.
- Remove unintended private keys from the index, rotate compromised keys
  where exposure is confirmed, and use an appropriate secret-management
  workflow. Git ignore rules alone do not erase committed history.

## Synthetic acceptance checks

`python -m unittest codeguard.tests.test_putty_ppk_paths -v`

`python -m unittest discover -s codeguard/tests -v`

`python scripts/validate_schemas.py`

`python -m codeguard scan --project . --format json`

The new tests cover exact and near-miss filenames, synthetic staged/index
behavior after worktree deletion, tracked-vs-staged after commit, deterministic
CLI output, policy exit codes, raw-path SHA-256 identity and redaction.
They do not establish production false-positive/false-negative rates.

## Review stack

This dedicated branch starts at PR #66 head
`4f1baec916d36c3269d7e91b31843f64c929a786` and must target
`phase3/codeguard-ignore-env-local-probes-issue-5` for a focused diff.
PR #66 and upstream PRs #17–#65 must merge or be safely reconciled before
this downstream draft is independently merge-ready. This is **partial**
Issue #5 implementation, not `Closes #5`. No automatic merge, approval,
issue closure or release.
