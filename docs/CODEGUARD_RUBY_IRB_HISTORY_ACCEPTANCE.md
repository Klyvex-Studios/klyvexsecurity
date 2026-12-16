# CodeGuard Ruby IRB history filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 recognizes the exact `.irb_history` basename in Git-tracked or staged paths, including nested and case-variant paths, as a **medium-severity / possible-confidence** review cue. Ruby's IRB may persist interactive commands to this conventional history file when history saving is configured. A filename alone does **not** prove that history saving is enabled, commands contain credentials, or any exposure has occurred.

This is local Git metadata classification only. The scanner does not read history, execute Ruby, parse source, contact networks, or reveal paths or contents. Finding metadata uses deterministic SHA-256 of the original Git path bytes; the displayed evidence is redacted.

## Acceptance checks

- Exact basename, nested paths and case variants are detected.
- Missing dot, alternate suffix, near-miss basename and explicit sample/example/template/dist suffixes do not trigger the new IRB cue.
- Generic `.bak` detection and Node.js REPL history detection retain their independent classifications.
- Synthetic staged-index tests include a deleted worktree file, deterministic repeated scans, hashed-path evidence, output redaction, and `scan`/`staged` parity.
- CI policy thresholds are exercised at medium and high severity; after a synthetic commit, staged findings disappear while tracked findings remain.
- Four new synthetic regression tests; no real secrets or unauthorized repositories are used.

## False positives, false negatives and release boundary

False positives include empty, deliberately sanitized, example-like but not explicitly suffixed, or otherwise harmless IRB history files. False negatives include custom `IRB.conf[:HISTORY_FILE]` paths, renamed files, ignored/untracked files, and histories saved by other Ruby tools. This filename-only rule cannot determine whether sensitive commands were entered.

No measured real-world precision/recall is claimed. Representative **authorized** repository false-positive measurements are still required before default-on release. No new dependencies, network access, automatic remediation, runtime instrumentation, or credential inference.

## Reproduce

```sh
python -m unittest codeguard.tests.test_ruby_irb_history_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and review

This dedicated branch starts from PR #99 head `47075f44cd6e4e6f5aec28995adedb29a2ee3715` and targets `phase3/codeguard-node-repl-history-path-issue-5`. The complete upstream PR #17–#99 chain must be merged and reconciled before this change is independently merge-ready. Review only the three-file delta against PR #99. Owner/critical review is pending. This is a **partial Issue #5 checkpoint** and does not close the issue.
