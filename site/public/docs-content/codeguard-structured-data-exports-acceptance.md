# CodeGuard structured personal-data export filenames — Issue #5 (partial)

## Dependency and review boundaries

This bounded checkpoint is stacked on PR #28, based on branch `phase3/codeguard-dotenv-quoted-comments-issue-5`. The upstream review chain is #28 → #27 → #26 → #25 → #24 → #23 → #22 → #21 → #20 → #19 → #18 → #17. Do not merge independently or claim Issue #5 is complete. The owner retains human review and merge control.

## Heuristic and privacy contract

The existing KLY-GIT-001 Git-path metadata scanner now recognizes **structured personal-data export filename candidates** with extensions `.tsv`, `.json`, `.jsonl`, and `.ndjson`. Detection requires both a whole-token personal-data subject (such as customer, client, employee, payroll or users) and a whole-token export or live-production cue (such as records, roster, dump, backup, export or production). Explicit example/sample/template/fixture/mock/test filename tokens suppress the new heuristic. Generic `users.json`, `client.json`, and `production-config.json` remain unflagged by this new rule to limit noisy results. Existing CSV and database-dump behavior is unchanged.

This is a **filename-only advisory**, not proof of sensitive data or an assertion that contents were inspected. The scanner reports `confidence=possible`, medium severity, a path SHA-256 digest and a generic pattern label. It does not read, emit, or transmit file contents, paths or personal data. Git-index staged mode is preserved. No network calls, ML, or new default-on content scanning are introduced.

## Synthetic validation and known gaps

`codeguard/tests/test_structured_data_exports.py` contains positive and negative filename matrices, token-boundary checks, and real temporary-Git integration checks for `scan` and `staged`: redacted output, deterministic results, and safe fixture isolation. All fixture contents are synthetic and non-sensitive.

The scanner intentionally misses ambiguous exports without both signals, non-listed extensions, files whose names conceal their purpose, and actual sensitive contents in innocuous filenames. Existing CSV classification is broader and is unchanged. The synthetic matrix is not a representative production false-positive measurement; Issue #5 requires further authorized validation before the scanner can be considered comprehensive or any additional rule is enabled by default.

## Acceptance gates

- [x] Code and synthetic tests committed on a dedicated stacked branch.
- [x] GitHub Actions [run #39805056868](https://github.com/Klyvex-Studios/klyvexsecurity/actions/runs/39805056868) passed on the implementation commit: Python 3.11 and 3.13 jobs both passed schema validation, CLI tests and CLI entry-point checks. Reverify after a new commit or PR creation.
- [ ] Owner review and reconciliation of upstream critical-review threads.
- [ ] Issue #5 overall coverage and false-positive measurement (outside this checkpoint).
