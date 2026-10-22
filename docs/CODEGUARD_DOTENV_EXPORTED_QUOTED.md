# Exported quoted dotenv assignments — Issue #5 partial checkpoint

This checkpoint extends the **default-off**, local-only Git-index candidate rule on PR #26. This branch is stacked on PR #26, which depends on PRs #25 through #17. It cannot be merged independently of the upstream PRs.

The existing quoted matcher did not recognize an optional shell-style `export` prefix in dotenv files. A separate, narrowly scoped matcher now recognizes single-line quoted assignments after `export` for the same five credential-like key names, including LF and CRLF. It is applied only to non-template `.env` / `.env.*` paths. Non-dotenv source files, known template files, comments, unrelated keys and short/placeholder values remain excluded from this new matcher. Existing quoted and unquoted behavior is unchanged.

The scanner reads bounded Git-index objects rather than working-tree contents, emits fixed text and hashed path identifiers rather than values or raw paths, and labels matches as `possible` rather than confirmed. No network access or default-on registration is introduced. Existing per-blob, aggregate-byte, candidate-count, finding-count and timeout bounds still apply.

Synthetic tests in `codeguard/tests/test_dotenv_exported_quoted.py` cover LF/CRLF, redaction, determinism, scope exclusions, placeholders, and mixed matcher ordering. Validate with `python -m unittest discover -s codeguard/tests -v` and `python scripts/validate_schemas.py` on Python 3.11 and 3.13. Human privacy/false-positive review and upstream merges remain required. This is not completion of Issue #5.

### CRLF acceptance repair

The pre-existing non-exported quoted-assignment matcher also needs an optional carriage return before the end-of-line anchor. This stacked branch includes that narrow repair and synthetic LF/CRLF regression tests for both dotenv and source-file candidates. The heuristic remains default-off; this change does not widen candidate keys or expose values. CI must be rerun on the resulting head before acceptance.
