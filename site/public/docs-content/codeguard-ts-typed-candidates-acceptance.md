# CodeGuard TypeScript typed credential-literal candidates — Issue #5 (partial)

## Dependency and scope

This bounded checkpoint is stacked directly on PR #37 (`phase3/codeguard-js-variable-assignments-issue-5`), which depends on PRs #17–#36. It must be reviewed against PR #37, not `main`, and is **not independently merge-ready**. It does not close Issue #5.

The existing experimental, **default-off** KLY-GIT-003 scanner now recognizes one-line TypeScript `const`, `let`, `var`, and `export` variable declarations with a credential-like name, an explicit `: string` annotation, and a single/double-quoted literal of 12–128 bytes. Only files ending in `.ts` qualify; the existing untyped JS/TS matcher remains unchanged. This is a narrow candidate heuristic, **not** TypeScript parsing or secret validation.

Excluded: JavaScript `.js`, `.tsx`/`.jsx`, other type annotations, union types, interpolated/computed values, multiline declarations, placeholders, line comments, standalone block comments, and declarations with trailing inline comments. The inherited standalone block-comment masker preserves line positions but is not a general-purpose lexer.

## Security and privacy acceptance

- The scanner remains explicitly registered only, not enabled by the ordinary `scan`, `staged` or `ci` CLI.
- Read-only local Git-index input is bounded by existing blob/count/byte limits; no network, hooks, secret verification or repository mutation.
- Findings use fixed text, `possible` confidence, an SHA-256 filename digest, line number and fixed pattern label `ts-typed-variable-declaration`; raw filenames and candidate values are never emitted.
- Synthetic positive tests exercise `const`, `export let`, `var`, LF/CRLF, stable ordering, deterministic redaction and `.ts`-only coverage.
- Synthetic negatives exercise comments, placeholders, other/union types, environment lookups and trailing inline comments; source line numbers are preserved.
- Existing untyped and generic quoted-assignment tests remain part of the full suite.

## Validation commands

Run with Python 3.11 and 3.13:

```sh
python scripts/validate_schemas.py
python -m unittest discover -s codeguard/tests -v
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
python -m codeguard ci --project . --format json
```

GitHub Actions must verify the final PR head before this checkpoint is treated as implementation-complete. No local full-suite run is claimed.

## Outstanding gates

The TypeScript heuristic remains default-off until representative false-positive/negative validation under Issue #10. Upstream reviews, the PR #17 unresolved review threads, merge reconciliation, and human review remain pending. No merge, approval or issue closure is authorized.
