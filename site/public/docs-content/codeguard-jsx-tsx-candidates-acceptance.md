# JSX/TSX credential literal candidates — Issue #5 (partial)

## Scope and stack

This bounded extension applies the existing **experimental, default-off**, local-only `KLY-GIT-003` Git-index credential assignment heuristic to `.jsx` and `.tsx` files. It adds no new credential regex and does not infer validity or execute source code.

**Stack:** `phase3/codeguard-jsx-tsx-credential-candidates-issue-5` starts at PR #45 head `3b9276360c8ad0e82d2cc9f1ed318e8cc502608e`, and its PR targets `phase3/codeguard-js-trailing-comments-issue-5` (PR #45). The full upstream chain is PRs #17–#45. This PR is **not independently merge-ready**; upstream branches must land and the stack must be reconciled before merging downstream.

## Detection and privacy boundaries

- `.jsx` follows the existing `.js` narrow `const`/`let`/`var` and `export` quoted-literal detection, including supported trailing `//` comments.
- `.tsx` follows the existing `.ts` rules, including **only** the narrow `: string` annotation case. TypeScript annotations remain excluded from `.jsx`.
- Existing standalone block-comment and static multiline-template suppression is applied to both extensions. No JSX expression parsing, template interpolation evaluation, dynamic expressions, or general data-flow analysis is added.
- `.mjs`, `.cjs`, source maps, and other suffixes are unchanged. Findings are **possible** heuristic matches, not confirmed secrets. Synthetic placeholders are excluded.
- The existing bounded Git-index object reader, candidate/findings limits, path hashing, deterministic line numbers and secret-value redaction remain in force. No worktree contents, network calls, telemetry or raw filenames/credential values in findings.

## Synthetic acceptance checklist

- [x] Added unit fixtures for `.jsx`/`.tsx` quoted literals, trailing comments, exported declarations, CRLF, case-insensitive suffix handling and stable redacted output.
- [x] Added `.tsx` annotated-literal coverage and `.jsx` negative annotation boundary.
- [x] Added static-template, block-comment, placeholder, expression and unsupported-suffix false-positive cases.
- [x] Added real temporary Git-index staged-vs-worktree and post-commit exclusion fixture.
- [x] Updated existing JS/TS source-scope test to reflect the deliberate JSX/TSX expansion.
- [x] GitHub Actions run #40053372228 passed on Python 3.11 and 3.13 at scanner/test commit `75e44bf3`: shared schema validation, all 171 CodeGuard tests, and CLI entry-point checks. This documentation-only update does not change the validated scanner or tests.
- [ ] Human review and broader Issue #10 false-positive measurement.

## Validation

```sh
python scripts/validate_schemas.py
python -m unittest discover -s codeguard/tests -v
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
python -m codeguard ci --project . --format json
```

This is a partial Issue #5 checkpoint; do not close the issue. No auto-merge or approval.
