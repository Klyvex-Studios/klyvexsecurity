# CodeGuard rclone configuration filenames — partial Issue #5

## Bounded implementation

Extend local, deterministic Git metadata rule `KLY-GIT-001` to recognize the conventional `rclone/rclone.conf` path (including nested directories and case-insensitive path components). A matching **immediate parent** directory named `rclone` is required; generic `rclone.conf` basenames elsewhere are not classified by this new cue.

The emitted finding is **medium severity / possible confidence**, with fixed pattern `possible-rclone-config filename`. rclone configurations can hold remote access keys, tokens, or references to encrypted credentials, but filenames alone cannot establish that credentials are present, valid, unencrypted, or compromised. The scanner does **not** open configuration contents, authenticate to remote storage, access networks, or execute commands. The Git path is represented only by its deterministic SHA-256 digest.

## Coverage and false-positive/negative boundaries

- Match `rclone/rclone.conf`, `.config/rclone/rclone.conf`, and nested equivalents, including case variants.
- Do not match `rclone.conf` at the project root, `other/rclone.conf`, unrelated names, or known `.example`, `.sample`, `.template`, `.dist` suffixes.
- Custom rclone config paths, untracked files, and credentials in other filenames are outside this metadata-only cue.
- A legitimate, empty, encrypted, or synthetic rclone configuration may still trigger a possible-exposure review cue. The rule does not claim confirmed leakage.
- SHA-256 path hashing prevents raw path output, but is not anonymity against guessed paths. No real-world false-positive rate is claimed from synthetic tests.
- Existing s3cmd `.s3cfg` classification is unchanged.

## Synthetic acceptance and validation

`codeguard/tests/test_rclone_config_paths.py` contains four regression tests covering exact parent/path/case matching, negative filename boundaries, staged Git vs worktree deletion, stable redacted hashes and deterministic JSON, and policy exit thresholds with staged removal/commit separation.

Run:

```sh
python -m unittest codeguard.tests.test_rclone_config_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Before any default-on promotion or public release, measure false positives on representative **authorized** repositories and document confidence limits. These fixtures are synthetic and cannot replace that measurement.

## Stack and review status

Branch `phase3/codeguard-rclone-config-paths-issue-5` starts from exact PR #94 head `38d361162f298dc1033b069155ff266788fb945b` and targets `phase3/codeguard-s3cmd-config-path-issue-5`. PR #94 depends on PR #93 and the earlier PR #17–#92 stack.

Review only this bounded three-file delta. The PR is **not independently merge-ready** until upstream dependencies merge and stacked branches are reconciled safely. This is partial Issue #5; do not use `Closes #5`, approve/merge automatically, close the issue, or claim release readiness.
