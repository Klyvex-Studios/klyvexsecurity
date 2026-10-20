# Git metadata scanner specification (Issue #5, partial)

This checkpoint defines local Git-index checks without reading or exporting source contents.

## Scope

- Identify tracked environment configuration files, key-like filenames, backup archives, logs, and possible production-data exports.
- In staged mode inspect only changed Git-index paths, not unstaged working-tree files.
- Report missing ignore coverage separately from confirmed tracked-file evidence.
- Keep all findings deterministic and redact any sensitive path component.
- Treat filename-only evidence as heuristic unless the Git-tracked status itself is the finding.

## Acceptance gate

Before implementation is enabled, add safe and vulnerable synthetic Git fixtures, false-positive checks, staged-vs-working-tree regression tests, and CI verification. No credential bytes should appear in output.

## Non-goals

This is not a claim that source-value detection, watch mode, dependency analysis, or all of Issue #5 is complete. Do not close Issue #5 on this documentation alone.
