# Experimental unquoted dotenv candidates (Issue #5)

This bounded checkpoint is stacked on PR #25 (which depends on #24 through #17). It is not independently merge-ready, and the detector remains default-off.

Extend the local Git-index heuristic to unquoted assignments for a fixed set of credential-like key names in `.env` and `.env.*` files. Known templates (`.env.example`, `.env.sample`, `.env.template`, `.env.dist`) are excluded from the unquoted matcher. The existing quoted matcher remains unchanged. Values are single-line ASCII token candidates of 12–128 bytes; optional trailing comments and `export` are supported. Other key names, multiline values, dynamic references and placeholders are outside coverage.

The scanner reads bounded Git-index objects, not working-tree bytes. It emits neither candidate values nor raw paths, reports only possible matches, and retains all existing byte, file-count, finding-count and timeout limits. No network calls or default-on scanner registration are added.

Synthetic tests cover CRLF, `export`, trailing comments, templates, placeholders, deterministic ordering, redaction, quoted compatibility and staged/worktree isolation. Run `python -m unittest discover -s codeguard/tests -v` and `python scripts/validate_schemas.py`. Human privacy/false-positive review, performance measurement and upstream merges remain outstanding. This does not close Issue #5.
