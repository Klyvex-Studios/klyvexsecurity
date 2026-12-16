# Unusual Git filename privacy acceptance — partial Issue #5

## Purpose and threat model

Git permits tracked paths containing newline, tab, non-ASCII Unicode and (on POSIX) arbitrary non-NUL bytes. A metadata-only security scanner must parse NUL-delimited Git inventories without treating embedded control characters as record separators, preserve the original path bytes for stable SHA-256 identifiers, and never echo filenames or synthetic file contents in CLI findings.

This checkpoint adds **tests only** to the existing cross-family synthetic matrix. It does not expand the detection policy, enable any experimental content rule, or assert that a filename match proves a secret exists.

## Acceptance criteria

- Two synthetic credential-candidate filenames containing embedded newline/tab and Unicode are staged beside a benign newline-containing filename. The scanner reports exactly two `KLY-GIT-001` findings, each with a SHA-256 digest of the original UTF-8 filename bytes and `possible` confidence.
- Staged and tracked scans remain deterministic; both `scan` and `staged` JSON CLI modes omit raw paths, escaped path spellings and synthetic file content.
- A separate synthetic control-path fixture covers ANSI ESC, carriage return, and bidirectional U+202E in credential-candidate filenames, plus a benign ESC filename. Both `scan` and `staged` are checked in **text and JSON** modes; no raw path, escaped spelling, or synthetic content marker may appear, and all three candidate SHA-256 digests must match the original Git path bytes.
- On POSIX only, a synthetic non-UTF-8 Git filename `b".env.\\xff"` is staged. Both index modes produce the SHA-256 digest of the **raw** Git bytes (not replacement-decoded text); JSON output does not expose the surrogateescaped path or content.
- Git is required for the tests. The non-UTF-8 case is skipped on non-POSIX platforms. The tests use an isolated temporary repository with synthetic marker contents, no credentials, network calls or external repositories.

## Validation commands

```sh
python -m unittest codeguard.tests.test_git_path_cross_family_matrix -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Run CI on Python 3.11 and 3.13 and record the final-head results before marking acceptance. Do not claim a successful CI run before it finishes.

## Limitations and release gates

These tests verify selected unusual filename classes, not exhaustive Git pathname handling, production performance or real-world false-positive rates. SHA-256 path digests are pseudonymous, not anonymous; predictable filenames may be guessable. The broader Issue #5 gates—authorized sample evaluation, meaningful false-positive/negative measurement, content-scanner review, upstream merge/reconciliation and release decisions—remain open.

## Dependency

Stacked directly on draft PR #115 head `5eafaf4b9669e596f4a48bf779f7dc61a6f251e0`; PR #115 depends on the existing #17–#114 chain. This checkpoint is **not independently merge-ready**. No auto-merge, approval, issue closure or release.
