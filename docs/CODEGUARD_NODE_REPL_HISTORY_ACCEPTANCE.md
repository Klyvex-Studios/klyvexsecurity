# CodeGuard Node.js REPL history filename acceptance — partial Issue #5

## Scope

KLY-GIT-001 now treats exact `.node_repl_history` Git-tracked or staged basenames (including nested paths and case variants) as **medium-severity, possible-confidence** review cues. The Node.js REPL may persist interactive commands in this conventional history file; commands sometimes contain sensitive data. **A matching filename cannot establish the contents, the presence of credentials, or an actual exposure.**

The scanner uses Git metadata only. It does not open, parse, execute, or transmit history files, run Node.js, or inspect remote services. Findings include deterministic SHA-256 digests of Git path bytes, not paths, filenames, commands, or credential values.

## Acceptance and limitations

- Exact, nested and case-variant `.node_repl_history` basenames match `medium / possible-node-repl-history filename`.
- Wrong basenames, extensions, near misses and explicit example/sample/template/dist suffixes do not trigger the new cue. Existing generic `.bak` detection remains independent.
- Synthetic Git index tests cover staged entries after worktree deletion, tracked/staged separation after commit, deterministic output, path hashing, redaction and CI policy thresholds.
- Existing Python REPL history classification is unchanged.
- False positives include empty, sanitized, intentionally committed, or test-only histories. False negatives include custom REPL history paths, renamed files, disabled history, and other REPL implementations.
- No real secrets, live repositories, credential inference, new dependencies, network calls, or automatic remediation. No real-world precision/recall claim is made.

## Reproduce

```sh
python -m unittest codeguard.tests.test_node_repl_history_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and release gate

This bounded Issue #5 change is stacked directly on PR #98 (head `0b4eb0549708faa7d09a65e42bc8ad0cfc2cdd4b`), transitively depending on PRs #17–#97. Review only this three-file delta; it is **not independently merge-ready** until upstream dependencies land and branches are reconciled. Passing CI does not substitute for owner review or critical-review status. Representative authorized-repository false-positive measurement remains outstanding. This PR is a partial checkpoint and does **not** close Issue #5.
