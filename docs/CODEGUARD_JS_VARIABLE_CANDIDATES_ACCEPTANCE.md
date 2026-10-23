# CodeGuard experimental JS/TS variable assignment candidates — Issue #5 (partial)

## Scope and dependency

This checkpoint is **stacked on PR #36** (branch phase3/codeguard-tracked-path-record-cap-issue-5) and therefore depends on PRs #17–#36. Its review base must be PR #36's branch, not main; it is **not independently merge-ready**. Issue #5 remains open.

The existing Git-index credential-assignment heuristic (KLY-GIT-003, 0.1.0-experimental) now recognizes a deliberately narrow JavaScript/TypeScript source form:

- One-line const, let, or var declarations, optionally prefixed with export.
- Credential-like identifier names: apiKey, api_key, secretKey, accessToken, authToken, or password (case-insensitive).
- Literal single- or double-quoted values of 12–128 characters, without escapes or embedded newlines.
- Only .js and .ts files already selected by the bounded local Git-index reader.

It does **not** evaluate expressions, read environment variables, parse TypeScript type annotations, follow data flow, or assert that a candidate is a valid secret. It intentionally does not cover .jsx, .tsx, multiline declarations, inline-commented declarations, or dynamically computed values. The existing dotenv and generic quoted-assignment patterns remain unchanged. As a conservative false-positive safeguard, JS/TS standalone `/* ... */` block comments (where the opener begins a line after optional whitespace) are masked before the assignment heuristics run, preserving byte offsets and line numbers. Unterminated standalone block comments are masked through end-of-file. **This is not a JavaScript lexer:** inline block-comment openers after code, template literals, and complex syntax are not comprehensively parsed; findings still require review.

**Security/privacy boundary:** This heuristic remains **default-off**. It must be explicitly registered by a developer; ordinary CodeGuard scan, staged, and ci commands do not enable it. It reads bounded local Git-index blobs only; no network, hooks, repository mutation, or external intelligence is used. Findings contain only a SHA-256 path digest, line number, fixed text, and a pattern label. Raw values and filenames are never emitted. Confidence remains possible, severity medium, and the output rule version remains experimental.

## Synthetic acceptance

codeguard/tests/test_js_variable_candidates.py covers:

- const, let, var, optional export, mixed-case/camelCase keys, LF and CRLF; deterministic ordering and redaction.
- Safe negative examples: comments, placeholders, environment lookups, short strings, unsupported TypeScript type annotations, inline comments, and nested declarations.
- Source-extension restrictions (.js and .ts only), and preservation of existing generic quoted-assignment matches.
- Standalone multiline/documentation and unterminated JS/TS block-comment exclusions, including generic assignment lines inside comments; genuine declarations after closed comments remain detectable at their original line numbers. A `/*` marker within an ordinary source string does not begin a standalone block comment.
- A real local Git staged fixture proving index bytes, rather than subsequently modified worktree bytes, are scanned; committed files no longer appear in staged-only results.

These are **synthetic** safe/vulnerable fixtures, not a real-world false-positive-rate measurement or proof of secret validity. Do not enable this heuristic by default until representative privacy and false-positive validation is performed under Issue #10.

## Validation

Run on Python 3.11 and 3.13:

~~~bash
python scripts/validate_schemas.py
python -m unittest discover -s codeguard/tests -v
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
python -m codeguard ci --project . --format json
~~~

CI verified 2026-10-23: GitHub Actions run #39964381135 succeeded for Python **3.11 and 3.13** on code/test and initial documentation commit d35e4a8e. Both jobs passed shared schema validation, the full CodeGuard unittest suite, and CLI entry-point checks. The subsequent documentation-only commit records this result without changing tested code. No local full-suite execution is claimed.

## Remaining work

Issue #5 remains open. This checkpoint adds one experimental, narrow syntax candidate only; it does not complete broad language-aware security analysis, prove real-world detection quality, or make a release claim. Upstream review and merge dependencies must be reconciled before merging this PR.

## 2026-10-23 acceptance-gap follow-up

An additional synthetic false-positive gap was identified in the PR #37 implementation: credential-looking assignments inside standalone JS/TS block comments could be flagged. This branch now masks only those standalone block-comment spans and adds three focused regression tests. The heuristic remains default-off, and this does not constitute a real-world false-positive measurement. **CI on the updated head must be verified separately;** the earlier run #39964381135 predates these code/test changes.
