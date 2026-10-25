# OpenSSH security-key identity Git filename cues — Issue #5 partial acceptance

## Scope and security boundary

The local-only deterministic `KLY-GIT-001` filename classifier recognizes the
exact OpenSSH hardware-backed identity basenames `id_ed25519_sk` and
`id_ecdsa_sk`, including nested paths and case variants. The existing
conservative `_PRIVATE_NAMES` classifier also recognizes matching `.pem`
names. A name match is **high severity / possible confidence**: it indicates
an identity file deserving local review, **not** proof of exposed plaintext
private-key bytes, an unprotected key, or compromise of a hardware authenticator.

Only tracked/staged Git filename metadata is used. No file contents, key handles,
hardware token interfaces, credential values, or network endpoints are read.
Evidence remains fixed and redacted, with a deterministic SHA-256 path digest.

## Boundaries and false positives

- Exact `id_ed25519_sk`, `id_ecdsa_sk` and nested/case variants are cues.
- Public `*.pub`, near-miss names, and explicit sample/template suffixes are
  not classified by this addition.
- Hardware-backed OpenSSH private-key stubs may be intentionally backed up or
  require a physical authenticator. A filename does not establish exploitability.
- Nonstandard identity names, historical Git objects outside the current index,
  and untracked paths are outside this rule.
- A path hash is not guaranteed anonymous against guessed filenames.
- Review flagged files locally. If unintended sensitive material is committed,
  use authorized repository remediation and key rotation as appropriate.
- Default high-severity CI threshold fails; an explicitly configured critical
  threshold does not. Do not treat passing CI as proof of repository safety.

## Synthetic acceptance and stack

Four tests cover exact/near-miss filenames, staged Git index metadata after
worktree deletion, deterministic/redacted `scan`/`staged`/`ci` output and
configurable policy, plus committed-versus-newly-staged behavior. No real keys.

```sh
python -m unittest codeguard.tests.test_openssh_security_key_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Stacked directly on PR #70 head `db5d14ab83d69f89fc82b1da5310d1b7560d201e`; base branch
`phase3/codeguard-pkcs8-p8-paths-issue-5`. PR #70 depends on #69 and the
upstream #17–#68 chain. Review this three-file diff only. **Not independently
merge-ready** until upstream dependencies land and branches are reconciled.
Partial Issue #5 only; no `Closes #5`, auto-merge, approval, issue closure or
release. Real-world false-positive rates are not measured.
