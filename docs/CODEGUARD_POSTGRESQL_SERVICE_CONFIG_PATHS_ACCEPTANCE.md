# CodeGuard PostgreSQL service configuration filename — partial Issue #5

## Bounded change

Extend local Git-metadata rule `KLY-GIT-001` to recognize the **exact**
conventional PostgreSQL client service-file basename `.pg_service.conf`,
including nested tracked or staged paths (case-insensitive). Return a
**medium-severity, possible-confidence** review cue named
`possible-postgresql-service-config filename`.

PostgreSQL service files can specify connection settings and sometimes a
password. A matching filename **does not establish** that a password exists,
that the file is authentic, or that credentials have been exposed. The scanner
never opens, parses, executes, transmits, or modifies the file. Finding
descriptions are fixed strings; the path is represented only by a deterministic
SHA-256 digest, not by its raw name or file contents.

## False positives, negatives, and security boundaries

- Ordinary `pg_service.conf` without the leading dot and arbitrary
  `*.conf` files are not classified as this cue.
- The existing `.example`, `.sample`, `.template`, and `.dist`
  exclusions apply. These suffixes are not a guarantee of safety.
- Empty, synthetic, or non-secret service files may trigger a review cue.
- Custom-named service files, untracked files, and passwords embedded in
  otherwise innocuous files are outside this filename-only rule.
- This does not alter existing `.pgpass` classification.
- No new dependency, network access, file-content inspection, telemetry,
  automatic remediation, or rule promotion is introduced.
- Path hashing provides deterministic redaction, not anonymity against
  dictionary attacks. Synthetic regression tests do not measure production
  false-positive rates.

## Four synthetic acceptance tests

`codeguard/tests/test_postgresql_service_config_paths.py` covers:

1. Exact basename, nested paths, and case-insensitive matching.
2. Generic/near-miss names, explicit sample exclusions, and `.pgpass` parity.
3. Git stage surviving a worktree deletion, stable SHA-256 path evidence,
   deterministic JSON output, and no raw paths or synthetic markers in output.
4. Medium-versus-high CI thresholds, staged removals, and committed-index
   separation.

Validation commands:

```sh
python -m unittest codeguard.tests.test_postgresql_service_config_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Before production enablement or release, review representative authorized
repositories and measure false positives; no real credentials or external
security targets are required for these synthetic tests.

## Dependency and review state

Branch `phase3/codeguard-postgresql-service-config-path-issue-5` starts
from PR #92 head `f14b704da329bfbee12d82562f6c16f1e548af68`
and targets its branch
`phase3/codeguard-mysql-client-credential-paths-issue-5`.

PR #92 depends on PR #91 and the earlier #17–#90 stack. Review only the
three-file delta; this PR is **not independently merge-ready** until its
upstream dependencies land and branches are safely reconciled. This is
partial Issue #5 only; no `Closes #5`, auto-merge, approval, or issue closure.
