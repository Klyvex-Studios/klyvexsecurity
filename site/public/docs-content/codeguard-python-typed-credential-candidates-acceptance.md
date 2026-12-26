# CodeGuard Python typed credential candidates — Issue #5 (partial)

## Scope and dependency

This checkpoint adds one experimental, default-off Python-only heuristic for
credential-like names annotated as str with a literal quoted value, e.g.
api_key: str = 'SYNTHETIC_NOT_A_REAL_VALUE_123456'. It is stacked on PR #39
(branch phase3/codeguard-index-record-integrity-issue-5), inheriting
the unmerged PR #17–#39 chain. Review this PR against PR #39, not main.
It does not close Issue #5 and is not independently merge-ready.

## Boundaries and security

- Only *.py files from the bounded local Git index are eligible.
- Only simple one-line name: str = 'literal' or double-quoted forms
  for the existing credential-like key names are candidates. Inline Python
  comments after the value are allowed. Case-insensitive key matching retains
  the existing naming convention; the Python str annotation is case-sensitive.
- Expressions, f-strings, multiline literals, non-str annotations and
  actual credential validity are not analyzed. This is not Python AST or
  data-flow analysis; code-looking text in docstrings can produce false positives.
- The existing placeholder filter and candidate/blob/finding limits apply.
  Values and raw filenames are never emitted; findings use hashed path
  evidence, stable IDs, possible confidence and redacted summaries.
- No new default-on scanner, network requests, runtime instrumentation,
  enforcement, auto-merge or deployment behavior.

## Synthetic acceptance

- [x] Positive annotated literals with CRLF, uppercase key and trailing comment.
- [x] False-positive negatives for comments, placeholders, short values,
      expressions, f-strings, unsupported annotations and language boundaries.
- [x] Existing untyped Python assignment matching remains unchanged.
- [x] Stable redacted evidence, line numbers and deterministic findings.
- [x] Staged Git-index content is scanned instead of modified worktree bytes.

## Validation

Required on Python 3.11 and 3.13:

    python scripts/validate_schemas.py
    python -m unittest discover -s codeguard/tests -v
    python -m codeguard scan --project . --format json
    python -m codeguard staged --project . --format json
    python -m codeguard ci --project . --format json

Verify the final PR head with GitHub Actions. Do not claim local full-suite
execution unless it actually occurred. False-positive measurement and wider
scanner graduation remain separate review gates under Issues #5 and #10.
