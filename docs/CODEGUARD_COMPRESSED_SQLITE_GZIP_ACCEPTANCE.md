# Gzip-compressed SQLite filename cues — Issue #5 partial acceptance

## Scope and boundaries

The local-only, deterministic `KLY-GIT-001` Git filename classifier now
recognizes `.db.gz`, `.sqlite.gz`, and `.sqlite3.gz` (case-insensitive,
including nested paths) as **medium-severity, possible-confidence** review
cues. This is a narrowly bounded extension of the existing compressed SQL/dump
filename checks; no existing rule is enabled or escalated.

Only Git-tracked or staged filenames are inspected. The scanner never opens,
decompresses, parses, or uploads a database, and it cannot establish that
any sensitive information exists. Evidence uses a SHA-256 path digest and
fixed text, not the path or contents. Digests are identifiers, not anonymity
guarantees.

## False positives, false negatives, and response

- SQLite gzip files may be intentionally tracked harmless samples or schema
  fixtures. Explicit whole-token fixture/sample/example/template/mock/dummy/
  synthetic/fake stems, listed plurals, and extension-only filenames are
  suppressed for the compressed database group. A real export misnamed as a
  fixture could therefore be missed; suppression is **not** a safety finding.
- `test` is intentionally not suppressed: test environments may hold real
  data. `prod-sampled` is not a whole-token fixture cue.
- Other compression algorithms (`.db.xz`, etc.), arbitrary filenames,
  untracked data, unreachable Git history, and content-level credential
  detection are outside this bounded checkpoint.
- A filename match is a review cue, **not confirmed compromise**. Verify
  suspected files locally under authorized handling procedures, remove
  sensitive exports from version control, assess Git history and rotate
  affected credentials only when evidence warrants it.
- These synthetic tests do **not** measure real-world false-positive rates.

## Validation and stack

```sh
python -m unittest codeguard.tests.test_compressed_sqlite_gzip_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Four synthetic regression tests cover positive and near-miss suffixes,
case/nested names, explicit fixture exclusions, staged index after worktree
deletion, deterministic redacted scan/staged/CI output, configurable policy
thresholds, and committed-versus-staged behavior. No real database data or
network requests are used.

This PR is stacked directly on PR #73
(`phase3/codeguard-compressed-db-dumps-issue-5`) at
`19351da34e781a37e8174f3a60beaaa395e3484a`, and inherits PR #73's
upstream PR #72 → PR #71 → earlier prerequisite chain. Review only this
three-file delta against PR #73. It is **not independently merge-ready**
until upstream dependencies land and are reconciled. This is partial Issue
#5 work: no `Closes #5`, approval, merge, release, or issue closure.
