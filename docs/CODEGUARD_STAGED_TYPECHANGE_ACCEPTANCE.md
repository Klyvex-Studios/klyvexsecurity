# Staged Git type-change acceptance — partial Issue #5

## Problem and evidence

Git reports a staged regular-file-to-symlink conversion as change type `T`. The previous staged inventory used `git diff --cached --name-only --diff-filter=ACMR -z`, which excluded `T`. A local synthetic repository reproduced a silent omission for `.env.production` converted to a symlink. Git's `--diff-filter=ACMRT` includes the sensitive filename.

This is a staged-path **false negative**, not evidence that a symlink target contains a secret. No symlink target or file contents need to be read.

## Bounded change

- Include `T` alongside added, copied, modified and renamed staged names in `codeguard/core.py`. Preserve NUL-delimited Git metadata, byte and record caps, timeouts, sanitized errors and redaction.
- Add a POSIX synthetic regression that commits ordinary `.env.production` and `README.md` files, then stages both as symlinks to a nonexistent target.
- Assert both type-changed paths appear in the staged inventory, but only the sensitive name creates a `KLY-GIT-001` finding.
- Verify `possible` confidence, original filename SHA-256, no raw filenames or synthetic marker/target in JSON CLI output, and no staged findings after committing the conversion.
- Do not dereference symlinks, read secrets, enable experimental content rules, scan remote repositories, or change CI policy.

## Validation

Reproduction was performed in an isolated local Git repository with synthetic files: the old `ACMR` filter returned an empty name list, while `ACMRT` returned both paths and Git reported both as `T`.

Required PR-head validation:

```sh
python -m unittest codeguard.tests.test_git_path_cross_family_matrix -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard staged --project . --format json
```

CI must run on Python 3.11 and 3.13. The new symlink fixture is POSIX-only; Windows skips it, so platform-specific behavior remains a coverage limitation. Verify final CI status before claiming acceptance.

## Dependencies and release gates

This checkpoint is stacked on PR #116 head `56837f75fe7281614fd805f2a0c83f055528cc01`, which itself depends on PRs #17–#115. It is not independently merge-ready. Issue #5 still requires false-positive/negative measurement on authorized samples, critical review, integration/reconciliation and owner decisions. No auto-merge, approval or issue closure.


## Additional audit: unresolved merge conflicts (U)

An isolated synthetic Git reproduction also found that `git diff --cached --name-only --diff-filter=ACMRT -z` omits *unmerged* index entries (status `U`). An unresolved conflict on `.env.production` therefore yielded an empty staged-path inventory even though the sensitive name remained in the Git index. This is a second metadata-only false negative, not proof of a leaked credential.

The staged inventory now includes `U` alongside `A/C/M/R/T` via `--diff-filter=ACMRTU`. A synthetic two-branch merge test creates conflicts for both `.env.production` and `README.md`, verifies that both filenames enter the staged inventory, that only the sensitive filename produces a `possible` finding, that the path SHA-256 is stable, and that neither filename nor synthetic contents appear in JSON reports. After resolving and committing the conflict, staged mode must return no findings.

Unresolved conflicts cannot be committed as-is, but the staged scanner must not claim a clean result solely because the index is conflicted. This change reads only Git path metadata, not merge-stage blobs or worktree conflict contents. The new test requires a local Git executable and remains synthetic/authorized only.

## Rename and deletion boundary regression (2026-10-28)

The staged filename inventory is intentionally scoped to paths **present or changed in the current Git index**, not all filenames ever recorded in repository history. Two additional synthetic tests pin this boundary:

- A Git-tracked benign file renamed into `.env.production` must appear in staged metadata as the **destination** and produce one possible-confidence `KLY-GIT-001` finding. Neither source/destination filename nor synthetic contents may appear in JSON output.
- A staged deletion of a previously tracked `.env.production` is visible under Git status `D`, but it must **not** be re-reported as a currently staged sensitive file: the path is absent from the current index. Full-snapshot scanning also must not report that removed path. A historical credential exposure is **not cleared** by deleting or renaming a file; history scanning and remediation remain outside this metadata-only checkpoint.

These are synthetic regression boundaries, not real-world precision/recall measurements. They do not enable content scanning, follow symlinks, inspect Git history, or change the default CI threshold. Critical review, authorized false-positive measurement, and stacked-PR integration remain required before Issue #5 acceptance.

## Rename-away false-positive boundary (2026-10-28)

A synthetic Git regression now covers the inverse of renaming a benign file into a sensitive filename. When an already tracked `.env.production` is renamed to benign `README.md`, Git reports an `R` status with both source and destination, but `git diff --cached --name-only --diff-filter=ACMRTU -z` reports only the destination. The current index no longer contains the sensitive name. Staged and full-snapshot filename scanning must therefore produce **no** `KLY-GIT-001` finding, and CLI JSON must not reveal either filename or the synthetic marker. The test checks Git's rename status explicitly, the staged inventory, both scanner modes, CLI output and privacy. This is a false-positive boundary test, **not** evidence that earlier Git history was scrubbed; past commits may still contain the original file and require separate remediation.

This change is test/documentation-only and does not modify production scanner logic or promote default-off content heuristics. It must pass both Python CI versions on the final PR head before acceptance.
