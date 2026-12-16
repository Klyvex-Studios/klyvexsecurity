# CodeGuard Redis 7 multipart AOF filename acceptance (partial Issue #5)

## Scope and evidence

Git-tracked and staged Git-index filenames using the conventional Redis 7
multipart append-only file layout receive a `KLY-GIT-001` **medium-severity /
possible-confidence** review cue (`possible-redis-multipart-aof filename`).

The case-insensitive basename shapes are:

- Exact manifest: `appendonly.aof.manifest`
- Numbered base segment: `appendonly.aof.<N>.base.rdb` or
  `appendonly.aof.<N>.base.aof`
- Numbered incremental segment: `appendonly.aof.<N>.incr.aof`

`N` is a non-zero, non-zero-padded decimal number with at most six digits
(1–999999). Names may appear inside any Git-tracked directory. These names
can denote Redis persistence metadata or data, but **a filename does not
prove actual Redis content, personal-data exposure, or a credential leak**.
The rule reads only bounded local Git filename metadata; it never opens,
parses, executes, decompresses, or transmits the referenced files.

## False-positive and false-negative boundaries

A harmless, intentionally committed, or synthetic file with a matching name
may be flagged. Existing explicit `.example`, `.sample`, `.template`,
and `.dist` suffix exclusions remain in force. This is deliberately not
a generic `.aof` or `.rdb` extension detector. The original exact
`dump.rdb` and `appendonly.aof` cue remains unchanged.

Custom Redis `appendfilename` prefixes, renamed files, nonstandard
numbering, indices above 999999, untracked files, and content-only leaks
are not covered. Git filenames can be user-controlled; a SHA-256 path hash
is deterministic redaction, not a guarantee of anonymity. Findings emit
only fixed descriptions, fixed pattern names, and path hashes. No
production false-positive rate or scanner completeness is claimed.

## Synthetic acceptance and regression coverage

`codeguard/tests/test_redis_multipart_aof_paths.py` contains four tests:

1. Exact manifest, base RDB/AOF and incremental AOF variants, nested paths,
   and case-insensitive classification.
2. Leading-zero/zero/over-limit indices, malformed variants, fixture suffixes,
   unrelated files, and unchanged legacy Redis/CLI-history classifications.
3. Git-index staged behavior after a worktree file is deleted, deterministic
   redacted scan/staged output, SHA-256 path identities, and false-positive
   exclusions.
4. CI policy thresholds (medium fails, high passes), commit/stage separation,
   and tracked Git inventory behavior.

Validation commands:

```sh
python -m unittest codeguard.tests.test_redis_multipart_aof_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and review

This dedicated branch `phase3/codeguard-redis-multipart-aof-paths-issue-5`
is based on the exact PR #90 head
`146481e7ceb20592d9c75b4895485481bc33bc1c` and targets
`phase3/codeguard-redis-persistence-paths-issue-5`. PR #90 is stacked
on PR #89 and earlier PRs #17–#88. Review this bounded delta only;
**not independently merge-ready** until the upstream chain merges and
the stack is reconciled.

Human review, authorized real-world false-positive measurement, and
release gating remain outstanding. This is partial Issue #5 work; no
`Closes #5`, automatic approval, merge, or issue closure.
