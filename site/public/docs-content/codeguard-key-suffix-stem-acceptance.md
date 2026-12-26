# Generic key suffix stem boundaries — Issue #5 partial acceptance

## Scope

The local, deterministic, Git-metadata-only `KLY-GIT-001` classifier now
requires a nonempty basename stem before treating `.key`, `.p12`, or
`.pfx` as possible private-key/keystore filenames. Bare extension-only
filenames (including uppercase variants) no longer produce high-severity
review cues. Nonempty names, nested paths, case variants, and the existing
conservative private-key PEM heuristic retain their prior behavior.

This aligns generic key extensions with the already established nonempty-stem
boundaries for `.p8`, `.ppk`, Java keystores, and compressed database
artifacts. No additional file types or rules are enabled.

## Privacy, confidence, and coverage

- A nonempty matching filename is still **high severity / possible confidence**,
  never proof of a real credential, an unencrypted key, or compromise.
- Only Git-tracked or staged path metadata is inspected. No key material is
  opened, parsed, logged, uploaded, or transmitted.
- Findings use fixed descriptions and SHA-256 path digests rather than raw
  filenames. A digest is not an anonymity guarantee.
- A genuinely sensitive file named only `.key`, `.p12`, or `.pfx` will no
  longer match this filename rule. This intentional false-negative tradeoff
  reduces high-severity noise from ambiguous extension-only paths.
- No policy default, risk threshold, ignore behavior, network access, or
  runtime functionality changes. Synthetic fixtures cannot establish
  real-world false-positive rates.

## Validation

```sh
python -m unittest codeguard.tests.test_key_suffix_stem_boundaries -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Four synthetic tests cover bare extension and near-miss exclusions,
nonempty positive names, uppercase/nested paths, preserved PEM matching,
staged-index behavior after worktree deletion, deterministic redacted
scan/staged output, CI policy thresholds, and committed-versus-staged
separation.

## Stack and review

This bounded Issue #5 checkpoint is stacked on PR #76
(`phase3/codeguard-zstd-long-suffixes-issue-5`) at
`1b40da0c925ed216ece8fa779636800243241433`. PR #76 depends on PR #75 and the upstream #17–#74 chain.
Review only this three-file delta. **Not independently merge-ready** until
upstream dependencies land and downstream branches are reconciled.
Issue #5 remains open. No auto-merge, approval, or issue closure.
