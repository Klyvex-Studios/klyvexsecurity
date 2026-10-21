# Git-index object boundary — Issue #5 partial checkpoint

## Implemented

`codeguard/scanners/index_blobs.py` provides a deterministic **internal**
inventory of regular stage-zero Git-index blobs. It uses local
`git ls-files --stage -z` metadata and returns byte-preserving filenames
and validated SHA-1/SHA-256 object IDs to the scanner implementation only.

- No working-tree contents or Git blob contents are opened.
- Symlinks, submodules and unresolved conflict stages are excluded.
- Staged mode includes only changed paths already selected by the CLI.
- An empty staged index remains empty, even with other tracked files.
- The internal path/object-ID inventory is **not** a public Finding and
  must never be printed or uploaded.
- Inventory parsing fails closed above 16 MiB of Git index output or 100,000
  records. A dedicated local Git subprocess reads at most 16 MiB + 1 byte
  from stdout and terminates when the bound is exceeded or a 10-second
  execution timeout is reached. Standard error is discarded to avoid
  exposing local paths or source data. This bounds stdout memory; parsing
  still duplicates a bounded portion of the output in memory.

## Verified regression scope

`codeguard/tests/test_index_blobs.py` exercises staged/worktree divergence,
empty staged indexes, symlink exclusion, tab/newline/non-ASCII filenames,
non-Git project behavior, and fail-closed parser resource limits using only
synthetic fixtures.

Run `python -m unittest discover -s codeguard/tests -v` and
`python scripts/validate_schemas.py` on Python 3.11 and 3.13.
CI results must be verified after the stacked PR is opened.

## Remaining before a credential-content rule may ship

This inventory alone does **not** detect credentials. A subsequent,
separately reviewed scanner must apply strict per-blob/file-count/total-byte
limits, skip binary/oversized objects with an explicit coverage report,
avoid following symlinks, inspect index blobs rather than unstaged files,
discard matches, and emit only redacted, heuristic findings.

Acceptance tests must include safe and candidate synthetic assignments,
staged-versus-working-tree divergence, size/coverage boundaries, output
redaction and deterministic JSON. Never use actual credentials as fixtures.

This is a bounded infrastructure checkpoint under Issue #5, **not** its
completion. The stacked PR depends on #20 -> #19 -> #18 -> #17.
