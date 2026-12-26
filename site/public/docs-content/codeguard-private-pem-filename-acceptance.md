# Conservative private-key PEM filename cues — Issue #5 (partial)

## Scope and dependency

This checkpoint extends the existing **filename-only** `KLY-GIT-001` Git
metadata scanner to recognize a narrow set of possible private-key PEM
filenames. It is stacked on PR #41
(`phase3/codeguard-python-multiline-string-filter-issue-5`); upstream
PRs #17–#41 must be merged and reconciled before independent merge.
Review only this three-file diff against PR #41. Do not close Issue #5.

## Detection boundaries

- Recognize exact SSH private-key basename stems (`id_rsa`, `id_dsa`,
  `id_ecdsa`, `id_ed25519`) with a `.pem` extension.
- Recognize `.pem` names containing **both** whole filename tokens
  `private` and `key`, split on dot, underscore or hyphen boundaries.
  Case-insensitive classification follows the existing scanner behavior.
- Do **not** flag all `.pem` files: certificates, CA chains, public keys,
  and ambiguous names remain unclassified by this extension.
- The existing `.example`/`.sample` suffix exemptions remain effective.
- The scanner reads **only Git metadata** and reports `possible`
  confidence, generic category and a stable path SHA-256 digest. It never
  reads or emits PEM contents or raw filenames. The digest is not a privacy
  guarantee against filename guessing.
- The existing KLY-GIT-001 rule is already enabled; this change adds a
  narrow heuristic to that rule, **not** a new default-on credential scanner.
  No claim of a verified private key or measured real-world false-positive
  rate is made. Issue #10 validation remains necessary.

## Synthetic acceptance

- [x] Exact SSH private-key stems and whole-token `private` + `key`
      names classify as high-severity *possible* metadata findings.
- [x] Public/certificate/ambiguous PEM names and sample suffixes remain
      excluded by this extension.
- [x] Tracked and staged Git-index fixtures preserve deterministic results,
      index/worktree isolation, redacted output and unchanged rule ID.
- [x] No network requests, file content inspection, key parsing, or
      automatic enforcement.

## Validation

Run on Python 3.11 and 3.13:

```sh
python scripts/validate_schemas.py
python -m unittest discover -s codeguard/tests -v
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
python -m codeguard ci --project . --format json
```

Record final-head GitHub Actions results in the PR body. These synthetic
fixtures do not establish field precision/recall or production readiness.
