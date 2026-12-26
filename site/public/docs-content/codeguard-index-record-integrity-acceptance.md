# CodeGuard Git-index record framing — Issue #5 (partial)

## Scope and dependency

This bounded hardening checkpoint is stacked on PR #38
(`phase3/codeguard-ts-typed-credential-candidates-issue-5`) and inherits
the unmerged PR #17–#38 chain. Review against PR #38, **not `main`**.
This change does not close Issue #5 or independently qualify for merge.

The existing bounded local `git ls-files --stage -z` inventory reader now
**fails closed** when output has an unterminated final record, a leading,
consecutive or otherwise empty NUL-separated record, or an empty filename.
Previously those malformed outputs could be skipped or parsed as an incomplete
inventory, creating a misleading clean scan. A truly empty output is still a
valid empty index.

## Acceptance and privacy

- [x] A valid empty index returns no blobs.
- [x] Valid NUL-terminated records retain unusual tab/newline filenames and
      deterministic path ordering.
- [x] Truncated, leading-NUL, lone-NUL, consecutive-NUL and empty-filename
      records raise a fixed, sanitized `CodeGuardError`.
- [x] Malformed Git index stages (outside 0–3) and noncanonical file modes
      are rejected instead of being silently skipped as unmerged/nonregular.
- [x] Legitimate symlink/gitlink modes and unmerged stages 1–3 remain excluded.
- [x] Even unselected malformed records fail closed in staged-only mode.
- [x] Malformed-record errors do not echo a synthetic private filename.
- [x] Existing record-count cap, regular-file filtering, staged-only behavior,
      subprocess timeout and byte caps are unchanged.
- [x] Synthetic tests use a mocked local Git output reader; no network or
      external security target is accessed.
- [x] No default-on rule, policy threshold, or automated enforcement changes.

## Validation

Run on Python 3.11 and 3.13:

```sh
python scripts/validate_schemas.py
python -m unittest discover -s codeguard/tests -v
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
python -m codeguard ci --project . --format json
```

Verify the **final PR head** using GitHub Actions. Do not claim a local full
suite was run unless it was actually executed.

## Outstanding gates

Issue #5 remains incomplete pending broader scanner validation, upstream
reviews, and false-positive measurement under Issue #10. Four owner review
threads on PR #17 remain unresolved. The automated Copilot reviewer has
reported quota exhaustion. Do not merge, approve, close issues, or declare
the stacked PR independently merge-ready.
