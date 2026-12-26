# CodeGuard PowerShell PSReadLine history-path acceptance (partial Issue #5)

## Scope and classification

Git-tracked or staged paths with an **immediate** `PSReadLine` parent and
the exact case-insensitive basename `ConsoleHost_history.txt` receive a
metadata-only `KLY-GIT-001` review finding: **medium** severity,
**possible** confidence, fixed pattern `possible-powershell-history filename`.

PowerShell's PSReadLine may persist interactive commands to this conventional
history file. Commands may include sensitive values, but a filename alone
**does not prove credentials or secrets are present**. The file may be empty,
sanitized, synthetic or intentionally committed. The scanner never reads,
parses or executes its contents.

## Boundaries and privacy

The immediate `PSReadLine/ConsoleHost_history.txt` path suffix is required,
including nested locations and case-folded variants. A bare
`ConsoleHost_history.txt` or the same basename under another parent is
not classified by this new cue. Suffix near-misses, sample files and other
shell history rules remain unchanged. Only slash-delimited Git paths are
supported; Windows filesystem paths are represented by forward slashes in Git.

The rule uses bounded local Git filename inventory. It makes no network
requests and emits neither the raw filename nor the history contents.
Findings include a fixed pattern and SHA-256 path digest; hashes do not
guarantee anonymity. No default-on content inspection is added.

**False positives:** harmless or intentionally versioned PSReadLine history
files will be flagged. **False negatives:** renamed history files, non-default
PSReadLine history locations, and files outside tracked/staged Git inventories
are not detected. Case-folding and the conventional directory requirement
prioritize predictable behavior over broad detection. Human review and
authorized false-positive measurement are still required before accuracy
claims.

## Synthetic acceptance

`codeguard/tests/test_powershell_psreadline_history_paths.py` provides four
tests covering:

1. Exact immediate parent, conventional basename, nested paths and case folding.
2. Wrong parent, suffix near-misses, sample exclusions and existing history cues.
3. Git-index staged detection after worktree deletion, deterministic redacted
   JSON output and exclusion of an unrelated same-basename text file.
4. Medium/high CI thresholds and committed-versus-staged separation.

Validation commands:

```sh
python -m unittest codeguard.tests.test_powershell_psreadline_history_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and review

Branch `phase3/codeguard-powershell-psreadline-history-issue-5` is stacked
on PR #88 head `3082ddd117efdc7353b7654eea6ba5cdb7ad33c1`.
It targets PR #88 branch `phase3/codeguard-cli-history-paths-issue-5`,
which depends on PR #87 and the earlier #17–#86 stack.
This is **not independently merge-ready** until upstream dependencies merge
and the stack is reconciled.

This is partial Issue #5 work: no `Closes #5`, approval, auto-merge,
issue closure, release or production accuracy claim.
