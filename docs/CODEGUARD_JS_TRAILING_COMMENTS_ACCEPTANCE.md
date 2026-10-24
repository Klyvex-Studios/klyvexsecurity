# JavaScript/TypeScript trailing-line-comment credential candidates — Issue #5 (partial)

## Dependency and scope

This is a **single bounded** false-negative repair for the experimental, default-off Git-index credential-assignment heuristic, `KLY-GIT-003`. The branch `phase3/codeguard-js-trailing-comments-issue-5` starts at PR #44's exact head (`59b7987d48eb9400736fd91fcfdbdfe07df61c4a`). Its PR must target PR #44's branch, not `main`. It depends on PRs #17–#44 and is **not independently merge-ready**.

Previously, the narrow JS/TS literal-declaration patterns only matched lines ending immediately after the quote or optional semicolon. Valid source like `const apiKey = 'SYNTHETIC_VALUE_123456'; // local example` was missed. This checkpoint permits an optional end-of-line `//` comment after a supported quoted literal, with or without a semicolon, for both plain JS/TS and TypeScript `: string` declarations.

## Security and false-positive boundaries

- Only `.js` and `.ts` Git-index blobs are affected. Python, PHP, JSON, dotenv, and other matching behavior is unchanged.
- No dynamic expression evaluation, network access, filesystem content read outside the existing bounded Git-index reader, or new default-on detection.
- Existing static multiline-template and standalone-block-comment suppression remains in effect. This is **not** a full JavaScript parser; `/* trailing block */`, JSX/TSX, multiline expressions, and general property assignments remain outside this change.
- A line beginning with `//`, a nonliteral expression, or a recognized placeholder is not a candidate. Matches remain `possible` evidence, never proof of a valid credential.
- Raw values, trailing comment text, and filenames are never emitted. Findings preserve stable path hashes, line numbers, rule IDs, and deterministic output.

## Synthetic acceptance

- [x] Local regex reproduction confirmed the previous implementation missed a valid JS literal followed by `//`, while matching the same literal without the comment.
- [x] Added unit tests for plain JS/TS, exported declarations, CRLF, TypeScript annotated literals, comment/placeholder/expression negatives, language boundaries, deterministic output and redaction.
- [x] Added a real temporary Git-index fixture proving staged bytes are read instead of modified worktree bytes, and committed files are excluded from staged-only scans.
- [x] Updated two pre-existing JS/TS negative-boundary assertions that incorrectly expected valid trailing-comment literals to remain undetected; the same fixtures now verify precise line numbers and redaction.
- [x] The first CI attempt (run #40052128080) identified those two stale assertions on Python 3.11 and 3.13; corrected on this PR branch before advancing.
- [x] GitHub Actions run #40052179807 passed on Python 3.11 and 3.13 at head `8bff1e02`, including shared schema validation, all 166 CodeGuard unit tests and CLI entry-point checks. This documentation-only follow-up does not alter the tested scanner or tests.
- [ ] Human review, upstream stack reconciliation and broader Issue #10 false-positive measurement.

## Validation commands

```sh
python scripts/validate_schemas.py
python -m unittest discover -s codeguard/tests -v
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
python -m codeguard ci --project . --format json
```

No issue closure or production readiness is claimed. The rest of Issue #5 remains open.
