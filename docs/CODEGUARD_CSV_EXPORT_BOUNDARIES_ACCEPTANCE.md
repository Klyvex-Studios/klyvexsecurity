# CodeGuard CSV export filename boundaries — Issue #5 (partial)

## Dependency and review boundaries

This checkpoint is stacked on PR #29 (`phase3/codeguard-structured-data-exports-issue-5`), itself dependent on PRs #28 → #27 → #26 → #25 → #24 → #23 → #22 → #21 → #20 → #19 → #18 → #17. This branch must be reviewed as a diff against PR #29's head, not against `main`. It is not independently merge-ready; no auto-merge, approval, or issue closure is authorized.

## Bounded change

The existing `KLY-GIT-001` CSV filename advisory previously accepted a personal-data substring anywhere in a CSV basename, including ambiguous names such as `endusers-export.csv` or `users.csv`. CSV detection now requires **both** a whole-token personal-data subject and a whole-token export/production cue, using the same conservative filename matcher as JSON/JSONL/NDJSON/TSV. Example, sample, template, mock, fixture and test filename tokens suppress this candidate heuristic. Existing CSV positives `customer-export.csv` and `employee_roster.csv` remain classified as medium-severity possible candidates; the prior generic label is preserved.

This is a **filename-only** heuristic, not proof of sensitive content. No file contents are opened for this rule, no raw paths or values are reported, and no network or remote scanner is introduced. Output retains the path digest, generic pattern, `confidence=possible`, and deterministic ordering. The change narrows an existing advisory, rather than enabling a new rule.

## Synthetic acceptance matrix

`codeguard/tests/test_csv_export_boundaries.py` covers positive/negative whole-token and sample boundaries, unchanged structured-data/backup classifications, and temporary-Git `scan` and `staged` tests with staged/worktree isolation. It asserts redacted output, path/content privacy, deterministic JSON and unchanged confidence/severity. All data are synthetic.

**Limitations:** Filename cues can miss genuine sensitive exports with neutral or misleading names; token matching is English-only and intentionally conservative. The matrix is not a measured real-world false-positive rate. Issue #5 requires broader authorized validation before claims of comprehensive coverage.

## Acceptance gates

- [x] Dedicated branch stacked directly on PR #29; no upstream history rewritten.
- [x] Scanner refinement, synthetic regression tests, and this documentation committed together.
- [x] GitHub Actions push run 39844361531 passed on implementation commit 350eef8010483c5beb3631d50b5c86f69aa0a210. Python 3.11 and 3.13 passed unit tests, schema validation and CLI checks. Documentation-only follow-up commits do not change the tested implementation.
- [ ] Owner review, upstream integration and broader Issue #5 validation.
