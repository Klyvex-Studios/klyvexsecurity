# CodeGuard AWS shared-credentials filename cue — partial Issue #5

## Bounded scope

Extend the existing local-only, deterministic, **metadata-only** Git path
classifier (`KLY-GIT-001`) to recognize a conventional AWS shared-credentials
filename only when its **immediate parent directory** is `.aws` and its
basename is exactly `credentials`. Root and nested paths qualify, e.g.
`.aws/credentials` and `app/.aws/credentials`.

A filename match is **not proof** that credentials exist or have leaked.
Keep **high severity, possible confidence**, fixed pattern
`possible-aws-credentials filename`, and SHA-256 path digest. No file
contents, raw paths, tokens, profiles, or user information are emitted.
No filesystem contents are opened by this scanner, no network is accessed,
and no new rule is enabled by default.

Do **not** flag generic `credentials`, `aws/credentials`,
`.aws/config`, `.aws/credentials.example`, sample/template files,
non-immediate parent matches, or other near misses. Case-insensitive
comparison follows the existing filename classifier. The existing
`.netrc`, `_netrc` and `.pgpass` behavior is unchanged.

## Synthetic acceptance criteria

- [x] Exact root/nested/case-variant path classification.
- [x] Near-miss and sample/config exclusion matrix.
- [x] Existing exact credential-dotfile behavior preserved.
- [x] Staged Git-index path remains detectable after worktree deletion.
- [x] CLI JSON evidence stays redacted and deterministic; staged-only
      behavior does not rescan committed files.
- [ ] Human review, upstream reconciliation, and eventual merge.

The tests use synthetic filenames and dummy contents only; no AWS accounts
or live secrets are accessed. This is a **possible** metadata indicator,
not a claim of measured real-world false-positive performance.

## Validation

From the repository root:

```sh
python -m unittest discover -s codeguard/tests -p 'test_*.py'
python scripts/validate_schemas.py
python -m codeguard --help
```

Record CI run and tested commit in the PR body. This checkpoint is stacked
on PR #50 (and upstream PRs #17–#49); it is **not independently merge-ready**
and does not complete Issue #5.
