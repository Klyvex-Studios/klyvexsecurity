# CodeGuard archive filename token boundaries — Issue #5 (partial)

## Stack and scope

This checkpoint is stacked directly on PR #30 (`phase3/codeguard-csv-export-boundaries-issue-5`). PR #30 depends on PR #29 and PRs #28 through #17. Review this branch against PR #30's head, not `main`. It is **not independently merge-ready**; upstream merges and owner review remain required.

The `KLY-GIT-001` filename-only archive advisory previously matched unbounded substrings such as `backup`, `dump`, `database`, `db-`, and `export` anywhere in a filename. That can flag unrelated tooling names like `backupplan.zip`, `database-client.zip`, and `exporter.zip`. The scanner now requires a whole filename token indicating backup, dump, or export. The recognized archive extensions remain ZIP, TAR.GZ, TGZ and 7Z. Example/sample/fixture/mock/test/template tokens suppress this conservative heuristic.

The scanner still reports `confidence=possible`, a generic classification and SHA-256 path digest. It never reads archive contents or emits raw paths or values. No network access, remote intelligence, new enabled rule or secret collection is added.

## Synthetic acceptance and limitations

`codeguard/tests/test_archive_token_boundaries.py` checks positive and negative whole-token boundaries, sample exclusions, unaffected non-archive classifications, temporary Git staging and worktree isolation, privacy and deterministic JSON output. All fixtures are synthetic. Real backups with neutral filenames (for example `dbbackup.zip`) can be missed; the advisory is intentionally conservative. This synthetic matrix is not a real-world false-positive measurement.

## Acceptance gates

- [x] Dedicated branch based on PR #30 head; upstream branch history untouched.
- [x] Bounded scanner refinement, synthetic regression tests and documentation.
- [x] GitHub Actions run #39865675799 passed: Python 3.11 and 3.13 jobs completed successfully, including shared schema validation, CodeGuard unit tests and CLI entry-point checks on implementation commit `0ba02833e52d3db0a07d7d176a5c75ca993a31b8`.
- [ ] Human review, upstream stack integration and broader Issue #5 validation.

No auto-merge, approval, issue closure or `Closes #5` declaration.
