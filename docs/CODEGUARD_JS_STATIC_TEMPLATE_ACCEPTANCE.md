# JS/TS static multiline template false-positive suppression — Issue #5 (partial)

## Scope and review dependency

This bounded CodeGuard checkpoint builds on PR #43
(`phase3/codeguard-service-account-json-candidates-issue-5`).
Review this PR against **PR #43's branch**, not `main`. It depends on
the upstream PR stack #17–#43 and is **not independently merge-ready**.
Issue #5 remains open; this does not complete the Git/secret scanner roadmap.

## Narrow behavior

The experimental, **default-off** `KLY-GIT-003` assignment heuristic
previously treated credential-like lines inside a multiline JavaScript or
TypeScript template string as assignments. A static template used for
documentation, examples or generated text is not executable source code.

For `.js` and `.ts` Git-index blobs only, this checkpoint masks the body
of a **complete, static, multiline** backtick template directly assigned
by a simple `const`, `let`, `var`, or `export const/let/var`
declaration. It handles escaped backticks and preserves all original
byte offsets, CR/LF positions and line numbers. A real assignment after
the template is still reported.

The mask is deliberately **not a JavaScript/TypeScript parser**.
Templates with active `${...}` interpolation, unterminated templates, non-declaration
expressions, and JSX/TSX remain outside this safeguard. In particular,
interpolated templates are left unmasked rather than silently suppressing
potentially executable expressions. An odd-length backslash run before
`${...}` escapes the dollar and makes it literal; an even-length run leaves
interpolation active. Both cases have synthetic regression coverage.
The existing standalone block-comment mask runs first. A residual false positive is possible; all findings
remain `possible`, not proof of a credential or exploitation.

The detector remains opt-in, local-only, deterministic, Git-index-based,
size-bounded, and redacted. No new scanner is enabled, no network requests
are made, and no secret values or filenames are emitted.

## Synthetic acceptance

- [x] Static JS and TS multiline template examples do not produce findings.
- [x] Real JS/TS credential-like assignments after templates remain visible
      at their original line numbers, with deterministic, redacted evidence.
- [x] Escaped backticks inside a static template do not end the mask early.
- [x] Active interpolated and unterminated templates are left unchanged;
      escaped dollar signs with odd/even backslash parity have synthetic tests.
- [x] Existing non-JS/TS assignment matching is unaffected.
- [x] A local staged-Git fixture uses index bytes, not later worktree edits.
- [x] Code/test/documentation head `258529d3` passed GitHub Actions
      #40038439856 on Python 3.11 and 3.13 (shared schemas,
      CodeGuard unit suite, CLI entry point). This documentation-only
      follow-up does not modify the tested scanner or tests.
- [x] Follow-up code/test head `e4799e10` passed GitHub Actions
      #40046877828 on Python 3.11 and 3.13 (shared schema validation,
      full CodeGuard unit suite, CLI entry-point checks).
- [ ] Human review, upstream reconciliation, and Issue #10 real-world
      false-positive measurement.

## Validation commands

```sh
python scripts/validate_schemas.py
python -m unittest discover -s codeguard/tests -v
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
python -m codeguard ci --project . --format json
```

This is a synthetic regression checkpoint, **not** a claim of complete
JS/TS parsing, independent merge readiness, default-on promotion,
or measured production detection quality.
