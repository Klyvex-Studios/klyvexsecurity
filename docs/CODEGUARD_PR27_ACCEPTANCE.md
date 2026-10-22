# PR #27 acceptance

Stacked on PR #26, which depends on PRs #25–#17. GitHub Actions run 39705749262 passed for Python 3.11 and 3.13, including unit tests, shared schemas and CLI checks. Human review is pending. This does not close Issue #5.

A subsequent bounded correction covers CRLF-terminated **non-exported** quoted assignments (in addition to the exported matcher). New synthetic tests verify ordering, deterministic redaction and negative cases. The earlier workflow run predates this correction; verify a new run before marking this repair validated.
