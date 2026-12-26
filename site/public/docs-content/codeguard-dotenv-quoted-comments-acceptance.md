# CodeGuard quoted dotenv inline-comment detection — PR #28 acceptance

**Issue:** #5 (partial implementation; this PR does not close it).  
**Stack:** PR #28 is based on PR #27 (`phase3/codeguard-dotenv-exported-quoted-issue-5`). It depends on #27 → #26 → #25 → #24 → #23 → #22 → #21 → #20 → #19 → #18 → #17. This is a stacked review diff, **not independently merge-ready**. Do not merge before upstream dependencies land and the owner reviews.

## Bounded implementation

- Extend the experimental, **default-off** local Git-index assignment heuristic to recognize single- and double-quoted dotenv values followed by `#` inline comments, with optional `export` and LF/CRLF endings.
- Keep the rule restricted to live `.env` and `.env.*` paths, excluding known example/sample/template/dist variants. The generic non-dotenv quoted matcher is unchanged.
- Read only bounded local Git-index blobs, not network resources or uncommitted working-tree values. Report redacted evidence, a path digest and line number; never emit matched values, full paths, or comment text.
- Treat every match as `possible`, not confirmed credential exposure. The heuristic does not verify credential validity.

## Synthetic regression acceptance

`codeguard/tests/test_dotenv_quoted_comments.py` covers:
- LF and CRLF; quoted and exported forms; deterministic line numbers and pattern classification.
- Redaction and stable findings through the scanner registry.
- Excluded templates and non-dotenv files; comments, placeholders and short values as negative cases.
- Compatibility with existing plain quoted, exported quoted and unquoted matchers.

## Verified checks

GitHub Actions run **#39791659642** on PR #28 head `9560fcab21bff37e314eaaeab0cfb7bc109553a6` completed successfully on **Python 3.11 and 3.13**. The job details were independently checked: both versions passed installation, shared-schema validation, the CodeGuard CLI unit-test suite, and CLI entry-point checks. Earlier run **#39777120050** also passed on code commit `c9492b00453cc0fceaa7175616dbec0554438ef8`. This acceptance-document update is documentation-only; do not interpret a missing new workflow run as proof that changed code was retested.

The `klyvex/critical-review` commit status remains **pending**; Copilot review is unavailable due to quota. Human review remains required. Four older review threads on upstream PR #17 remain unresolved and must be reconciled before the stack is merged.

## Non-goals / release gates

This PR does not enable the heuristic by default, prove detection completeness, measure a production false-positive rate, implement other Issue #5 detectors, close any issue, or approve/merge upstream work. Only authorized/synthetic fixtures were used.
