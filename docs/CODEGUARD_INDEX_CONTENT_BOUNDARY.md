# Git-index content indicator checkpoint (Issue #5)

The next bounded scanner must read only regular Git-index blobs. It must
never use unstaged working-tree contents in staged mode, follow symlinks,
emit matched bytes, or send source code to external services.

Limit eligible file types, blob sizes, total bytes and file count.
Report incomplete coverage explicitly. Findings should distinguish
unverified filename/content heuristics from confirmed Git metadata.

Acceptance tests must include synthetic safe and candidate assignments,
staged-versus-working-tree divergence, symlinks, oversized files, output
redaction, and deterministic JSON. No actual credentials are fixtures.

This specification is not an implementation or Issue #5 completion.
