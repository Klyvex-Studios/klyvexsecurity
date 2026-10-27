# CodeGuard fish shell history filename acceptance — partial Issue #5

## Scope

KLY-GIT-001 now treats an exact `fish/fish_history` Git-tracked or staged path, including nested data directories and case variants, as a **medium-severity, possible-confidence** review cue. The immediate parent directory must be `fish`; unrelated `fish_history` basenames, near misses and explicit sample/template suffixes are excluded.

The conventional fish shell history file may store interactive commands, which sometimes include sensitive values. **Filename evidence cannot establish that a file contains credentials, personal data, or even valid fish history.** The scanner does not open, parse, execute, or transmit history files, and does not call the fish shell. Only deterministic SHA-256 path digests are included in findings; filenames, file contents and synthetic marker strings are not emitted.

## Acceptance and limitations

- Exact and nested case-variant paths classify as `medium / possible-fish-shell-history filename`.
- Negative fish-history cases include generic `fish_history`, wrong parents, nested wrong parents, `.txt` and near-miss suffixes, and sample/template filenames. A `.bak` suffix still triggers the **pre-existing generic backup rule**; it does not trigger the new fish-history cue.
- Synthetic Git index tests cover staged entries after worktree deletion, tracked/staged separation after commit, deterministic redaction, and CI policy exit codes.
- Existing `.bash_history` classification is unchanged.
- No claim of actual credential leakage, history contents, real-world precision/recall, or comprehensive shell history coverage. False positives include empty, sanitized, or intentionally versioned histories; false negatives include custom history locations and renamed files. No real repositories or secrets are used for validation.
- No new dependencies, network calls, runtime instrumentation, or broader scanner rules.

## Reproduce

```sh
python -m unittest codeguard.tests.test_fish_shell_history_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and release gate

This bounded Issue #5 change is stacked directly on PR #97 (head `49b2c5c7ac98908e13f356c096e073ab50ad05b1`) and transitively on PRs #17–#96. Review only this three-file delta. It is **not independently merge-ready** until its upstream dependencies merge and the stack is reconciled. Automated critical-review status and human owner review remain separate from passing unit tests. Representative authorized-repository false-positive measurement is still outstanding; this synthetic matrix does not replace it. Issue #5 is not closed.
