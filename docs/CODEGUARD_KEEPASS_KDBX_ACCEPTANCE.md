# CodeGuard KeePass vault filename cue — Issue #5 partial acceptance

## Scope and rationale

This bounded checkpoint adds a **filename-only** Git metadata cue for
KeePass 2.x `.kdbx` password-vault artifacts with a nonempty basename.
A vault may hold sensitive credentials, but `.kdbx` is normally encrypted.
The presence of such a filename in Git is **not evidence** of plaintext
passwords, an invalid vault, weak encryption, exposure to an adversary, or
a confirmed compromise. Therefore `KLY-GIT-001` reports **medium
severity / possible confidence** and remains a review advisory.

The scanner uses only local Git tracked/staged filename metadata; it does
not open, parse, decrypt, copy or transmit a vault. Evidence contains fixed
strings and SHA-256 of the raw Git path bytes, never the original path,
basename, content, credential or machine-local filesystem location.
No network access, runtime instrumentation or default policy change occurs.

## Boundaries, false positives and remediation

- Matches `vault.kdbx`, nested paths and uppercase `.KDBX`.
- Does not match bare `.kdbx`, `vault.kdbxx`, `vault.kdbx.txt`, or
  conventional `.example`, `.sample`, `.template`, `.dist` suffixes.
- Sample suffix suppression is a noise-control heuristic, **not** proof
  that the named file is safe. Renamed vaults, historical Git objects and
  untracked files are outside this filename rule.
- Encrypted vaults may be intentionally version-controlled. A finding
  requires local review rather than automatic deletion or credential
  rotation. Confirm sharing policy and access controls first. If real
  credentials were exposed, use an authorized response and rotation plan.
- Default `fail_on = "high"` does not fail CI for this medium cue. An
  explicit `[codeguard] fail_on = "medium"` setting does.

## Synthetic acceptance and validation

```sh
python -m unittest codeguard.tests.test_keepass_kdbx_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

The tests cover positive/negative filename boundaries, case-insensitive
matching, staged-index-only data after worktree deletion, tracked-versus-
staged semantics after commit, deterministic JSON, fixed redacted evidence,
path SHA-256 identity and explicit medium-threshold CI policy behavior.
These synthetic tests do **not** measure real-world false-positive rates.

## Review dependency

Branch `phase3/codeguard-keepass-kdbx-paths-issue-5` starts from the
exact head of PR #67, commit `49d5e04a852b5eb72728bb7d4adcac9392b11c2a`,
and must target `phase3/codeguard-putty-ppk-paths-issue-5` for a
reviewable three-file diff. PR #67 depends on #66 and upstream #17–#65.
This draft is **not independently merge-ready** until upstream changes
are reviewed, merged or safely reconciled. This is **partial** Issue #5;
do not use `Closes #5`. No auto-merge, approval or issue closure.
