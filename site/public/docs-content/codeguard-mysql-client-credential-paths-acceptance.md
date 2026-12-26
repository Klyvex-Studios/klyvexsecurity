# CodeGuard MySQL client credential filenames — partial Issue #5

## Scope and rule

The Git metadata-only `KLY-GIT-001` scanner now recognizes two exact
conventional MySQL client credential-capable basenames, including nested
Git-tracked and staged paths (case-insensitive):

| Basename | Severity | Confidence | Why review |
| --- | --- | --- | --- |
| `.my.cnf` | high | possible | Client option files can contain plaintext authentication settings |
| `.mylogin.cnf` | medium | possible | MySQL login-path stores can retain encrypted authentication material |

These are **filename-only review cues**, not confirmed credentials, exposure,
compromise, or proof that any particular file contains a password. The rule
never opens, parses, executes, decrypts, or transmits the matched file. It
returns fixed rule descriptions and SHA-256 hashes of path bytes, not raw
paths or file contents. The `scan`, `staged`, and `ci` paths retain the
existing local-first, deterministic, redacted behavior.

## Boundaries and false-positive review

- Generic `my.cnf`, `mylogin.cnf`, and arbitrary `*.cnf` are **not**
  classified: MySQL server configurations are frequently non-sensitive.
- Existing `.example`, `.sample`, `.template`, and `.dist` suffix
  exclusions apply. A suffix exclusion is not proof that the contents are safe.
- Legitimate, empty, encrypted, and synthetic files can match; a matched
  filename must be reviewed rather than automatically treated as a leak.
- Renamed/custom MySQL client files, untracked files, and content-only
  credential leaks remain outside this filename rule.
- A deterministic path hash is redaction, not a privacy/anonymity guarantee.
  No real-world false-positive rate or production completeness is claimed.

## Synthetic acceptance checks

`codeguard/tests/test_mysql_client_credential_paths.py` adds four tests:

1. Exact conventional names, nested paths, and case-insensitive matching.
2. Negative boundary corpus, fixture exclusions, and existing rule parity.
3. Staged index after worktree deletion, deterministic redacted JSON output,
   SHA-256 path evidence, and safe-vs-candidate separation.
4. Medium/high CI policy thresholds and committed-vs-staged index behavior.

Commands:

```sh
python -m unittest codeguard.tests.test_mysql_client_credential_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

The synthetic corpus is a regression fixture, **not** an authorized
real-repository false-positive measurement. Human review and such
measurement remain outstanding before broad rule promotion or release.

## Stacked review dependency

This dedicated branch `phase3/codeguard-mysql-client-credential-paths-issue-5`
starts at exact PR #91 head `a9fe6c182961fc108d3ec7a52ca9bd151e876946` and targets
`phase3/codeguard-redis-multipart-aof-paths-issue-5`.
PR #91 depends on PR #90 and the earlier #17–#89 stack. Review only the
three-file delta; it is **not independently merge-ready** until upstream
dependencies land and the stack is safely reconciled.

Partial Issue #5 only. No automatic merge, approval, issue closure, new
network access, credential content inspection, or `Closes #5`.
