# CodeGuard tracked-path inventory bounds — Issue #5 (partial)

## Scope and dependency

This bounded security-hardening checkpoint follows PR #33 (`phase3/codeguard-archive-fixture-cues-issue-5`), with upstream PRs #32–#17. The PR targets **PR #33's head**, not `main`; it is **not independently merge-ready** until upstream reviews, merges and safe reconciliation. This does not close Issue #5.

The tracked-file metadata scanner previously used an unbounded `git ls-files -z` capture. It now reads a maximum of **16 MiB + 1 byte** of filename inventory through a shell-free subprocess with a **10-second timeout**. Excessive output, timeout, Git failure or launch failure returns a sanitized error rather than silently reporting zero findings or exposing path contents. The reader terminates and reaps the process on failure.

The change does **not** inspect source content, contact a network service, alter finding classification, change staged-index semantics, or print Git paths. Separate bounded Git-index blob handling remains unchanged.

## Synthetic acceptance

`codeguard/tests/test_tracked_path_bounds.py` checks:

- Normal tracked sensitive-file detection and path redaction.
- A deliberately tiny output cap: fail-closed, sanitized error and no partial JSON report.
- A simulated Git process-launch failure: no raw exception text.
- Git-index filename detection when the staged file is absent from the worktree.

The existing Git path and scanner tests remain required. Local isolated subprocess-reader smoke validation passed 2/2 synthetic cases before commit; this is **not** a substitute for the repository test suite. GitHub Actions must validate Python 3.11 and 3.13, schema and CLI entry point at the final PR head.

## Limitations

Very large repositories with over 16 MiB of tracked-path names will fail closed until the inventory design supports safe streaming. No field false-positive rate is claimed. Copilot review quota errors do not constitute a clean code review. Human review and the upstream PR stack remain outstanding.

Do not auto-merge, approve, or close Issue #5; do not use `Closes #5` for this partial checkpoint.

## Truncated-inventory acceptance follow-up (2026-10-23)

The tracked-path reader now rejects missing final NUL terminators and interior empty NUL records. Git `ls-files -z` guarantees a trailing NUL for each valid path; accepting truncated output could otherwise silently miss sensitive artifacts. Empty inventory and correctly terminated inventory remain valid. New synthetic mocked-process cases assert fail-closed behavior and sanitized error messages without exposing filenames. This is a scoped correction on the existing PR #34 branch; downstream PR #35 must be reconciled with the updated head before the stack can merge. Re-run all CI checks after this commit; this note does not itself assert CI success.

## Empty-record fail-closed follow-up (2026-10-23)

A lone NUL byte or an inventory beginning with NUL is not a valid `git ls-files -z` filename stream: it represents an empty filename record. The prior parser rejected interior repeated NULs but accepted a lone leading NUL and could silently treat it as a clean scan. The tracked-path reader now rejects all leading empty records while continuing to accept truly empty stdout and valid NUL-terminated names. Synthetic mocked-process regression cases cover the lone NUL and a leading NUL before a sensitive filename; errors remain sanitized. This is a partial Issue #5 correction on existing PR #34, and downstream PR #35 must incorporate the updated upstream head. Verify CI on the new commits before marking this follow-up accepted.
