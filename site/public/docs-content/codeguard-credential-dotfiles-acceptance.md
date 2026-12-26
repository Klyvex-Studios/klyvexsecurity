# CodeGuard credential dotfile filename cues — partial Issue #5

## Bounded scope

Extend the existing deterministic, local-only, metadata-only Git filename scanner
(`KLY-GIT-001`) to flag exactly three credential-store basenames:

- `.netrc` — conventional netrc authentication configuration.
- `_netrc` — Windows-compatible netrc filename.
- `.pgpass` — PostgreSQL password-file convention.

A tracked or staged filename is **not proof that it contains a secret**.
The finding remains **high severity, possible confidence**, with the fixed
`possible-credential-dotfile filename` pattern and a SHA-256 path digest.
No contents are opened, credentials parsed, paths printed, or network calls
made. Existing rule registration, policy exit behavior and activation remain
unchanged.

Matching is exact-basename and case-insensitive (consistent with the existing
filename classifier). Do **not** flag similarly named documentation,
configuration, sample, template or distribution files such as
`notes.netrc`, `.netrc.example`, `.pgpass.sample` or `_netrc.dist`.
Do not extend this rule to broad `.rc`, `.cnf` or `.ini` filename patterns.

## Acceptance and limitations

- [x] Synthetic positive matrix: all three exact basenames, including case variants.
- [x] Synthetic negative matrix: sample/template/dist names and near misses.
- [x] Staged Git-index path remains visible after unstaged worktree deletion.
- [x] CLI JSON findings use hashed paths, fixed metadata, possible confidence,
      and deterministic output; synthetic content and raw filenames are absent.
- [x] Once fixtures are committed, staged-only filename checks return none
      while a full tracked scan continues to detect all three names.
- [ ] Human review, upstream stack reconciliation and eventual merge.

These are filename-only heuristics. No real credentials, real user data or
external targets are needed or used. No default-off content heuristic is
enabled, and no real-world false-positive rate is claimed.

## Validation

From the repository root:

```sh
python -m unittest discover -s codeguard/tests -p 'test_*.py'
python scripts/validate_schemas.py
python -m codeguard --help
```

CI result and tested commit are tracked in the PR body. This checkpoint is
stacked on PR #49 and is **not independently merge-ready**. It is partial
Issue #5 work; do not close the issue until its full acceptance criteria
and required dependency stack are merged.
