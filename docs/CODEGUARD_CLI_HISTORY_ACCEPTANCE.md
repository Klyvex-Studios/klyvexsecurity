# CodeGuard interactive CLI history filename acceptance (partial Issue #5)

## Scope and classification

Git-tracked or staged files with the **exact** case-insensitive basenames
`.bash_history`, `.zsh_history`, `.python_history`, `.mysql_history`
and `.psql_history` receive a metadata-only `KLY-GIT-001` review
finding with **medium** severity, **possible** confidence, and the fixed
pattern `possible-cli-history filename`.

Interactive shell and database CLI history may contain commands, sensitive
queries or credentials entered at a prompt. A tracked filename **does not
prove any secrets exist**: histories can be empty, synthetic, sanitized or
intentionally included. No history file is read, parsed or executed.

## Boundaries and safety

Only the exact basenames are matched, including nested paths. Near misses
such as `bash_history`, `.bash_history.local` and `.psql_history.txt`
are not new cues. Existing sample suffixes (`.example`, `.sample`,
`.template`, `.dist`) remain excluded. Existing `.env`, `.envrc`
and other Git path checks are unchanged.

The rule uses bounded local Git filename metadata, no network or external
intelligence, no file content, and no actual credentials. Output uses fixed
descriptions and SHA-256 path digests, not raw filenames or file contents.
A digest is not an anonymity guarantee.

**False positives:** deliberately committed non-sensitive history files
will be flagged. **False negatives:** renamed history files and files
outside the Git tracked/staged inventory are not detected. Filename-only
classification cannot measure true positive rate or prove exfiltration.
Human review and broader authorized accuracy evaluation are pending.

## Synthetic acceptance

`codeguard/tests/test_cli_history_paths.py` contains four tests:

1. Five exact history basenames, nested paths and case folding.
2. Sample suffix/near-miss negatives and existing `.env`/`.envrc` parity.
3. Staged Git-index detection after deleting the working-tree copy,
   deterministic JSON and no raw filenames or synthetic marker disclosure.
4. Medium/high `ci` policy thresholds and committed-versus-staged separation.

Validation:

```sh
python -m unittest codeguard.tests.test_cli_history_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and review

Dedicated branch `phase3/codeguard-cli-history-paths-issue-5` is stacked
on the exact PR #87 head `7b5645a93a6fac6cdcea8e456a7760199d6c4113`,
which itself depends on PR #86 and the earlier #17–#85 stack. The PR
must target the PR #87 branch for a reviewable delta. **Not independently
merge-ready** until the upstream PRs merge and this branch is reconciled.

Partial Issue #5 only: no `Closes #5`, auto-merge, approval, release or
production accuracy claim. No new default-on content scanning.
