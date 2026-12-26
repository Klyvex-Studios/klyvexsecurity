# CodeGuard s3cmd configuration filename — partial Issue #5

## Bounded implementation

Extend the local Git-metadata rule `KLY-GIT-001` to recognize the exact conventional s3cmd client configuration basename `.s3cfg`, including nested tracked or staged paths (case-insensitive). Emit a **medium-severity, possible-confidence** review cue named `possible-s3cmd-config filename`.

The s3cmd client may store S3-compatible access credentials in this configuration file. Filename metadata **does not establish** that the file contains a usable credential, that a secret was exposed, or that the file is genuine. No file content is read or parsed, and no network call, telemetry, execution, or automatic remediation is introduced. The path is represented by a deterministic SHA-256 digest rather than raw text; findings contain only fixed descriptions.

## False-positive and false-negative boundaries

- Exact `.s3cfg` only; `s3cfg`, `*.s3cfg`, `.s3cfg.old`, and unrelated configuration files are not this rule's cues.
- The existing `.example`, `.sample`, `.template`, and `.dist` suffix exclusions remain. These do not certify that a file is safe.
- Empty, non-secret, or synthetic s3cmd configuration files can trigger a review cue. A matching filename is not confirmed credential exposure.
- Custom s3cmd config names, untracked files, and credential values in other filenames are outside this metadata-only rule.
- Existing `.pgpass` classification is unchanged.
- SHA-256 path hashing is deterministic redaction, not anonymity against filename guessing. Synthetic tests are not a production false-positive measurement.

## Synthetic acceptance and validation

`codeguard/tests/test_s3cmd_config_paths.py` contains four tests covering:

1. Exact filename, nested paths, and case-insensitive matching.
2. Near misses, sample/template exclusions, and preservation of an existing credential filename rule.
3. Git stage vs worktree deletion, stable path hashes, deterministic JSON, and absence of raw paths or synthetic markers.
4. Medium/high CI policy thresholds, staged removals, and committed-index separation.

Run:

```sh
python -m unittest codeguard.tests.test_s3cmd_config_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Before default-on promotion or release, validate on representative **authorized** repositories and measure false positives; synthetic fixtures alone do not establish real-world accuracy.

## Stack and review state

Branch `phase3/codeguard-s3cmd-config-path-issue-5` was created from the exact PR #93 head `2443e5077a6721b2690bce5bf3da66b8298d6e73` and targets `phase3/codeguard-postgresql-service-config-path-issue-5`. PR #93 depends on PR #92 and the earlier #17–#91 stack.

Review only this three-file delta. This branch is **not independently merge-ready** until upstream PRs land and dependencies are safely reconciled. This is partial Issue #5: no `Closes #5`, no automatic merge/approval/closure, and no release claim.
