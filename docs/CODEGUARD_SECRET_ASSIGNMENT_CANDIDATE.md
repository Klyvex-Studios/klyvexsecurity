# CodeGuard candidate rule validation

This change adds a deterministic local candidate rule for Issue #5. It is disabled by default and is stacked on PR #24.

The implementation reads Git-index objects using the existing bounded readers. It does not inspect the working tree or transmit data. Output is limited to fixed messages, hashed file identifiers and line numbers. The rule reports possible matches only; it cannot establish that a value is valid.

Acceptance coverage uses synthetic fixtures for staged-versus-working-tree behavior, deterministic output, placeholder exclusions, and fail-closed resource limits. Candidate scope is deliberately narrow: selected text files, single-line quoted assignments, and a fixed set of key names. Binary data, unsupported extensions, unquoted or multiline assignments are not covered.

Resource budgets are 256 candidate files, 256 KiB per file, 4 MiB total, and 256 findings. The rule must remain disabled until independent false-positive, privacy, and performance review. Issue #5 remains open, and all upstream PRs require review.
