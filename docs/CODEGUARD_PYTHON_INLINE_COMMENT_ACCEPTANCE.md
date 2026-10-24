# CodeGuard Python quoted inline comments — partial Issue #5

## Problem and bounded change

The experimental, **default-off** local Git-index rule KLY-GIT-003
already recognizes simple Python credential-like quoted assignments and
typed ": str" assignments, but the untyped form previously missed a real
literal followed by a Python # comment:

    api_key = 'SYNTHETIC_NOT_A_REAL_KEY_123456' # local fixture

A new Python-only, line-anchored pattern handles this syntax without
evaluating expressions, expanding credential names, or scanning worktree
contents. The detector remains deterministic, local-first, bounded, and
**possible** confidence; findings redact the value and path. The existing
tokenizer-based multiline-string filter excludes supported docstrings and
triple-quoted examples.

## Acceptance checks

- [x] Two quoted inline-comment variants, including CRLF, are detected at
  their original line numbers with py-quoted-inline-comment metadata.
- [x] Synthetic credential bytes, paths, and comment text do not appear in
  findings or JSON serialization; repeat scans are deterministic.
- [x] Commented-out assignments, placeholders, short literals, runtime
  lookups, and expressions remain excluded.
- [x] JavaScript, TSX, and PHP files do not inherit Python # syntax;
  dotenv's existing quoted-comment rule remains separate.
- [x] Multiline Python string examples remain suppressed, while a real
  assignment after the closing delimiter is detected.
- [x] Existing untyped and typed Python assignment classification is unchanged.
- [x] A synthetic Git fixture proves staged index content is authoritative
  despite worktree modifications; staged-only results disappear after commit.
- [x] GitHub Actions PR-head run #40061456555 passed on Python 3.11
  and 3.13: 181 CodeGuard unit tests, shared JSON-schema validation, and
  CLI entry-point checks. This run includes the updated legacy dotenv
  boundary expectation for the new Python-only detection.
- [ ] Human review and upstream stacked PR merges/reconciliation.

## Limits and security boundary

This is not a Python AST/data-flow scanner or a credential validity check.
Escaped quotes, f-strings, concatenations, multiline expressions, other
types, arbitrary identifiers, and malformed syntax remain outside guaranteed
coverage. The heuristic does not read real credentials for these tests,
perform network calls, upload code, or enable any rule by default.

The change is one bounded slice of Issue #5 and does **not** close the issue.

## Validation

Run from the repository root:

    python -m unittest discover -s codeguard/tests -p 'test_*.py'
    python scripts/validate_schemas.py
    python -m codeguard --help
