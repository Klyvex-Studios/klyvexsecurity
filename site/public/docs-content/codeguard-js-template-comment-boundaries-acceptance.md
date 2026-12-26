# CodeGuard static JS template / block-comment boundaries — partial Issue #5

## Problem and bounded correction

The experimental, **default-off** `KLY-GIT-003` Git-index assignment heuristic
masked standalone `/* ... */` blocks before masking complete static
multiline backtick templates. A documentation line beginning with `/*`
**inside** a valid static template could therefore consume the rest of the
file as an unterminated comment, hiding a real credential-like assignment
after the closing backtick (false negative).

The narrow fix masks supported **complete, static** multiline template bodies
first, preserving byte positions and line endings, and then masks standalone
block comments. It applies only to existing `.js`, `.ts`, `.jsx`, and
`.tsx` heuristic coverage. Real block comments remain suppressed.

## Acceptance and synthetic scenarios

- [x] Regression test: a standalone `/*` line inside a complete static
  template must not hide a later real assignment, across JS/TS/JSX/TSX.
- [x] Regression test: assignment-like text inside the template stays ignored.
- [x] Regression test: genuine terminated and unterminated standalone block
  comments remain ignored.
- [x] Regression test: staged Git-index content, not the modified worktree,
  determines findings; after commit, staged-only findings disappear.
- [x] Tests assert deterministic line numbers and redact synthetic values,
  paths, and documentation text.
- [x] GitHub Actions run [#40059830236](https://github.com/Klyvex-Studios/klyvexsecurity/actions/runs/40059830236) passed on Python 3.11 and 3.13: 176 unit tests, shared-schema validation, and CLI entry-point checks. The five new synthetic tests passed in the 3.11 job logs; PR-head final verification follows this documentation-only commit.

## Limits / non-goals

This is **not** a general JavaScript lexer, parser, SAST engine, or proof of
credential validity. The existing static-template matcher only handles simple
complete variable-declaration templates without active interpolation.
Complex/nested/interpolated templates, JSX expressions, arbitrary comments,
and dynamic assignments remain outside guaranteed coverage. No rule is
enabled by default; findings retain `possible` confidence and redacted
evidence. No network calls, source uploads, secret logging, worktree
inspection, or automatic enforcement are introduced.

## Local validation command

```bash
python -m unittest discover -s codeguard/tests -p 'test_*.py'
python scripts/validate_schemas.py
python -m codeguard --help
```

The first test specifically covers the formerly missed candidate while
preserving legitimate block-comment exclusions. This is only one bounded
checkpoint of Issue #5; it does **not** close the issue.
