# CodeGuard Redis persistence filename acceptance (partial Issue #5)

## Scope and evidence level

Git-tracked or staged files with the exact, case-insensitive conventional
Redis persistence basenames `dump.rdb` or `appendonly.aof` receive a
`KLY-GIT-001` **medium-severity / possible-confidence** filename review cue
(`possible-redis-persistence filename`).

Redis RDB snapshots and append-only persistence files can contain application
data, but a filename alone **cannot establish that a file is Redis data, contains
private information, or represents a credential leak**. This is a review cue,
not a confirmed vulnerability. The rule never reads, parses, or executes files.

## False positives, false negatives, and privacy

Matching is limited to exact basenames, including nested Git paths, with
case folding. This intentionally does **not** flag arbitrary `.rdb` or
`.aof` files, `mydump.rdb`, or `appendonly.aof.1.incr.aof`.
Explicit sample/template suffixes are excluded by the existing classifier.

**False positives:** a harmless, synthetic, or intentionally committed file
named `dump.rdb` or `appendonly.aof` will be flagged even when it is not
a Redis persistence file. **False negatives:** renamed snapshots, custom
Redis persistence names, Redis 7 multipart AOF segments, files outside the
tracked/staged Git inventories, and untracked files are not covered. No
production false-positive rate is claimed from synthetic fixtures.

The scanner uses bounded, local Git filename inventories and emits only a
fixed pattern plus a SHA-256 digest of the path. It does not emit filenames,
file contents, or credentials, and makes no network calls. Path hashes are
not anonymity guarantees.

## Synthetic acceptance

`codeguard/tests/test_redis_persistence_paths.py` adds four tests:

1. Exact Redis default basenames, nested paths, and case-folded variants.
2. Near-misses, sample exclusions, multipart AOF exclusions, and regression
   checks for existing CLI history classifications.
3. Git-index staged detection after worktree deletion, deterministic output,
   redaction, and exclusion of an unrelated `.rdb` file.
4. Medium/high CI policy thresholds and committed-versus-staged separation.

Validation commands:

```sh
python -m unittest codeguard.tests.test_redis_persistence_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and review

Branch `phase3/codeguard-redis-persistence-paths-issue-5` is stacked on
PR #89 head `c010960be4c4f3e7512b61ce2a98260f67b6bfd7` and targets
PR #89 branch `phase3/codeguard-powershell-psreadline-history-issue-5`.
PR #89 depends on PR #88 and the earlier #17–#87 stack. This change is
**not independently merge-ready** until upstream PRs merge and the stack is
reconciled.

This is partial Issue #5 work: no `Closes #5`, auto-merge, approval, issue
closure, release, or unsupported production accuracy claim.
