# CodeGuard tracked Git inventory record cap — Issue #5 (partial)

## Dependency and scope

Stacked on PR #35 (`phase3/codeguard-bounded-staged-paths-issue-5`), which depends on PRs #34 through #17. This branch must be reviewed against PR #35's head, not `main`. It is **not independently merge-ready** until the upstream stack lands and is reconciled.

The existing tracked-path reader already rejects more than 16 MiB of Git `ls-files -z` output, but an inventory containing millions of tiny filenames could fit under the byte limit and still create a very large tuple and scanner workload. This checkpoint adds a **100,000-record** cap, checked from NUL terminators *after* malformed-inventory validation but *before* splitting into path records. Exactly 100,000 valid paths remain supported; larger inventories fail closed with a fixed, sanitized message. The existing 16 MiB cap, 10-second timeout, Git subprocess cleanup, and filename redaction are unchanged.

The cap applies only to **tracked Git filename enumeration**. Staged enumeration retains its independent 100,000-record cap. No content-based secret scanner, network access, Git mutation, new heuristic, or change to rule severity is introduced.

## Synthetic acceptance and validation

`codeguard/tests/test_tracked_path_record_cap.py` tests empty, single and exact-cap valid inventories; an over-cap NUL-delimited inventory rejected without leaking sensitive-looking names; and the real CLI failing closed without a partial JSON report. It also verifies that staged mode remains independent of the tracked-path cap.

Validation commands on Python 3.11 and 3.13:

```bash
python scripts/validate_schemas.py
python -m unittest discover -s codeguard/tests -v
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
python -m codeguard ci --project . --format json
```

CI outcome: **verified 2026-10-23** — [GitHub Actions run #39952345904](https://github.com/Klyvex-Studios/klyvexsecurity/actions/runs/39952345904) completed successfully on Python **3.11** and **3.13**. Both jobs passed schema validation, the complete CodeGuard unittest suite, and CLI entry-point checks on implementation/test commit `08eb14e0` (with the subsequent documentation-only commit introducing no code changes). No local full-suite execution is claimed. These synthetic cases establish boundary behavior, not a measured real-world false-positive rate.

## Follow-up and non-goals

Issue #5 remains open: content indicators, broader privacy review, safe/vulnerable fixture coverage and real-world false-positive measurements still require validation. Copilot quota errors are not clean reviews. Do not auto-merge, approve, or close Issue #5; this partial checkpoint must not use `Closes #5`.
