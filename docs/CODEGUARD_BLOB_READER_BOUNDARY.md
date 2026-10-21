# Bounded Git-index blob reads — Issue #5 partial checkpoint

## Scope

`codeguard/scanners/blob_reader.py` adds an internal, local-only primitive
for reading the exact Git object ID returned by the stage-zero inventory in
`codeguard/scanners/index_blobs.py`. It does **not** inspect working-tree
paths, follow symlinks, scan the network, enable detection rules, or emit
findings. Returned bytes are private scanner input and may be sensitive:
never log, upload, print, or include them in public Finding metadata.

## Limits and error behavior

- One object read is capped at **256 KiB** (or a lower caller-supplied limit).
- The reader requests at most the limit plus one byte from stdout.
- An oversized object returns `BlobRead(status="oversize", content=None)`;
  no partial content is retained.
- The local Git subprocess has a **10-second** kill timer, uses no shell,
  disables stdin and discards stderr. Failures produce fixed diagnostics.
- Git object IDs are restricted to validated lowercase SHA-1/SHA-256 hex.
- The reader reaps its subprocess and closes the pipe on success and failure.

This is a **per-object** bound, not a complete scanning budget. A future
content-based scanner must enforce aggregate byte/file-count limits, provide
explicit skipped/coverage accounting, separate confirmed from heuristic
evidence, measure false positives, and emit only redacted findings. None of
those features are claimed or enabled here.

## Synthetic acceptance

`codeguard/tests/test_blob_reader.py` checks exact-size binary reads,
oversize skipping without retained prefixes, malformed inputs, sanitized
subprocess failures, timeout cleanup, and index-versus-worktree isolation
with disposable Git repositories.

Run `python -m unittest discover -s codeguard/tests -v` and
`python scripts/validate_schemas.py`; verify both Python 3.11 and 3.13
GitHub Actions jobs on the committed branch. This checkpoint remains
stacked on PR #23 -> #22 -> #21 -> #20 -> #19 -> #18 -> #17 and does not
complete Issue #5.

## Verification checkpoint

GitHub Actions run 39659439468 passed on the PR head for Python 3.11 and 3.13.
Human review and the upstream PR chain remain pending. This partial change does not close Issue #5.
