# CodeGuard Python multiline-string candidate suppression — Issue #5 (partial)

## Scope and dependency

This bounded false-positive reduction applies only to the existing **experimental,
default-off** Python Git-index credential-assignment heuristic. It is stacked
directly on PR #40 (`phase3/codeguard-python-typed-credential-candidates-issue-5`),
with upstream PRs #17–#40 still pending. Review the diff against PR #40, **not
main**. This is partial Issue #5 work, not a completion or issue-closing PR.

## Behavior and security boundaries

- Python's standard-library tokenizer identifies complete multiline STRING
  tokens; credential-like lines *inside* those tokens are suppressed. This
  covers ordinary triple-quoted docstrings and multiline string literals,
  including optional string prefixes supported by the tokenizer.
- Single-line real assignments outside those tokens still produce the same
  deterministic, redacted, `possible`-confidence findings, with original line
  numbers. Existing staged Git-index semantics and bounded blob readers remain.
- Suppression is accepted **only if tokenization completes successfully**.
  Malformed/unsupported Python input falls back to the prior heuristic, rather
  than silently claiming a clean scan. This can leave false positives in
  malformed source; it does not prove a string is a docstring or parse data flow.
- The tokenizer is local-only. No code or filenames leave the machine. No
  network calls, source disclosure, default-on promotion, or enforcement.
- JavaScript/TypeScript, dotenv and other file types are unchanged. The
  heuristic remains incomplete: dynamic expressions, obfuscation, multiline
  actual credential assignments, and real-world false-positive rates are
  outside this checkpoint.

## Synthetic acceptance

- [x] Ignore both typed and untyped credential-looking lines inside valid
      triple-double- and triple-single-quoted multiline strings.
- [x] Detect real typed and untyped assignments following those strings;
      preserve original line numbers and deterministic redacted output.
- [x] Malformed/unclosed multiline source does not silently suppress matches.
- [x] Existing non-Python candidate matching is unchanged.
- [x] A real isolated Git repository fixture confirms staged-index content
      is used instead of a changed worktree file.

## Validation commands

On Python 3.11 and 3.13, run the existing CI workflow with:

```sh
python scripts/validate_schemas.py
python -m unittest discover -s codeguard/tests -v
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
python -m codeguard ci --project . --format json
```

The final PR-head GitHub Actions run is the authoritative validation evidence;
do not claim local full-suite execution unless it actually occurs. Issue #10
false-positive measurement and human review are still required before any
rule is enabled by default.
