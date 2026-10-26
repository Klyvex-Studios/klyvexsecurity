# Compressed SQL/database dump Git filenames — Issue #5 partial acceptance

## Scope

The local-first, deterministic `KLY-GIT-001` filename classifier now includes
compressed database export names ending in `.sql.gz`, `.sql.xz`, `.sql.bz2`,
`.sql.zst`, `.dump.gz`, `.dump.xz`, `.dump.bz2`, and `.dump.zst`.
Uncompressed `.sql`/`.dump` handling is unchanged. Existing `.sql.gz`
detection now applies the same explicit synthetic-fixture exclusions as the
seven newer compressed formats, fixing inconsistent false-positive handling.

These are **medium-severity, possible-confidence review cues** only.
The scanner uses Git-tracked or staged filename metadata; it does **not**
decompress archives, inspect file contents, access the network, or establish
whether a dump contains personal data, credentials, or any real records.
Findings use a SHA-256 digest of the path and a fixed message, not the
path or file contents.

## False positives, blind spots, and remediation

- A tracked compressed SQL file may contain only harmless schema or synthetic
  fixtures; filename metadata cannot distinguish this from a real data dump.
- Explicit `.example`, `.sample`, `.template`, and `.dist` suffixes
  are excluded. For these eight compressed formats only, whole filename-stem
  tokens `example`, `sample`, `template`, `fixture`, `mock`, `dummy`,
  `synthetic`, `fake` (and their listed plurals) are also excluded, as are
  extension-only names with no stem. `test` is deliberately not excluded,
  since test environments can contain real exports. Prefix suppression may
  miss a genuinely sensitive file misnamed as a fixture; none of these
  exclusions guarantees safe contents.
- Nonstandard extensions, renamed exports, old unreachable Git history,
  untracked files, and secrets in other formats remain outside this rule.
- These eight extensions are intentionally narrow; generic `.xz`, `.zst`,
  `.bz2`, and `.gz` files are not treated as database dumps.
- Path digests are stable identifiers, not anonymity guarantees.
- Inspect suspected exports locally; if actual sensitive content is found,
  remove it from tracked files, investigate Git history, and follow the
  authorized data-handling and incident-response process.

## Synthetic acceptance

Four regression tests cover suffix and negative boundaries (including
`.dump.bz2`, `.sql.gz` fixture parity, explicit fixture-prefix exclusions, nonempty-stem checks, and
near-miss names), staged-index
metadata after worktree deletion, redacted deterministic CLI/CI behavior
and policy thresholds, and committed-versus-newly-staged distinctions.
The fixtures contain no real database content. Synthetic test pass rates
must not be represented as measured real-world false-positive rates.

```sh
python -m unittest codeguard.tests.test_compressed_dump_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Stacked review

This partial Issue #5 change is based on PR #72
(`phase3/codeguard-firebase-adminsdk-filenames-issue-5`) and should be
reviewed against that exact branch. PR #72 is stacked on PR #71 and upstream
PRs #17–#70. This downstream change is **not independently merge-ready**
until the prerequisite stack lands and is reconciled.

No `Closes #5`, approval, auto-merge, issue closure, or release is implied.
