# CodeGuard additional TAR archive format coverage — Issue #5 (partial)

## Scope and dependency

This bounded checkpoint extends the conservative Git filename-only archive advisory to uncompressed TAR and TAR.XZ, TAR.BZ2, and TAR.ZST. It is stacked directly on PR #31 (`phase3/codeguard-archive-token-boundaries-issue-5`), which depends on PRs #30 through #17. The downstream PR must target PR #31's branch, not `main`, until its upstream stack lands. It is not independently merge-ready.

The existing whole-token backup/dump/export requirement and example/fixture exclusions remain in force. This is an advisory with `confidence=possible`, not proof that any archive contains private data. The scanner does not open archives, inspect content, make network calls, or emit file paths or credential values. This change does not enable the experimental secret-assignment scanner.

## Synthetic acceptance

`codeguard/tests/test_tar_archive_formats.py` checks all newly supported suffixes, existing TAR.GZ/TGZ/ZIP behavior, neutral archive and sample exclusions, unaffected non-archive rules, and staged/index-versus-worktree behavior. The temporary Git fixture checks deterministic JSON, generic evidence, hashed path metadata, and absence of filenames/content in emitted output. All test content is synthetic.

## Limits and review gates

- Neutral filenames (such as `source.tar`) are intentionally not flagged; this can miss real backups.
- This synthetic classification matrix is not a production false-positive measurement.
- No file-content scanning or archive extraction is introduced.
- [x] Source change, synthetic tests and documentation prepared on a dedicated stacked branch.
- [x] GitHub Actions push workflow #39869977299 passed on implementation commit `29b52d631bf3df0b32dadefbe8189baadb49b70a`; Python 3.11 and 3.13 CLI jobs completed successfully (unit tests, schema validation and entry-point smoke checks).
- [ ] Owner review, upstream integration and broader Issue #5 completion.

Do not merge, approve, close Issue #5 or use `Closes #5` for this partial checkpoint.
