# CodeGuard PKCS#8 `.p8` Git filename cue — Issue #5 partial acceptance

## Scope

Extend the local-only deterministic `KLY-GIT-001` Git filename classifier to
nonempty `*.p8` basenames, case-insensitive and including nested paths. PKCS#8
`.p8` files are commonly used for private signing/authentication keys (for
example, Apple service keys), but **a filename does not prove its contents**.
Findings are **high severity / possible confidence**, never confirmed exposure.

Only Git tracked/staged filename metadata is inspected. The scanner does not
read, parse, decrypt, upload or transmit the file. Evidence uses fixed strings
and a SHA-256 digest of raw Git path bytes; filenames and contents are not emitted.

## Boundaries and false positives

- Detects `AuthKey_TESTONLY.p8`, `nested/PROD.P8` and `apns-key.p8`.
- Ignores bare `.p8`, nonmatching extensions, and `.example`, `.sample`,
  `.template`, `.dist` filename suffixes.
- A `.p8` file may be encrypted, synthetic, non-secret, or otherwise
  intentionally shared. Review locally; do not assert compromise or rotate
  credentials solely from a filename.
- Arbitrarily named keys, untracked paths and historical Git objects outside
  the current index are not covered by this metadata-only rule.
- Suffix exclusions reduce noise but cannot certify that excluded files are safe.
- Default `ci` high-severity policy fails for this cue; a deliberately set
  `[codeguard] fail_on = "critical"` policy does not.
- If a real signing key was unintentionally committed, follow the owner's
  authorized revocation/rotation and repository-history response procedure.

## Synthetic acceptance

```sh
python -m unittest codeguard.tests.test_pkcs8_p8_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Four regression tests cover suffix boundaries and case, staged-only Git index
metadata after worktree deletion, deterministic redacted CLI output, default
and configurable CI thresholds, and committed versus staged behavior. Fixtures
contain no real private keys. Real-world false-positive rates are not measured.

## Stack and review

This dedicated branch is stacked directly on PR #69 head
`6a6944d59ca8e94497fa1f8f068a7ba8e2c955ab`, targeting
`phase3/codeguard-java-keystore-paths-issue-5`. PR #69 depends on #68 and
the upstream #17–#67 chain. Review only this three-file diff. **Not independently
merge-ready** until upstream dependencies merge and are safely reconciled.

Partial Issue #5 only; do not use `Closes #5`. No auto-merge, approval, issue
closure, deployment, network access or release.
