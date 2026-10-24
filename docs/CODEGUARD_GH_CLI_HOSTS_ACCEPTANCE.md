# CodeGuard GitHub CLI hosts.yml filename cue — Issue #5 partial acceptance

## Scope and security model

The local, deterministic, metadata-only `KLY-GIT-001` scanner recognizes
the exact `gh/hosts.yml` immediate-parent/basename combination, including
the conventional `.config/gh/hosts.yml` and nested variants. GitHub CLI's
hosts configuration **can** contain an OAuth token, but it may contain only
non-secret configuration. A filename is **not proof of credential exposure**.

Findings use **high severity / possible confidence**, a fixed
`possible-gh-cli-hosts filename` pattern, SHA-256 of the Git path, and
constant redacted evidence. Neither paths nor file contents are emitted.
No GitHub CLI configuration is opened and no network access is performed.

## Conservative boundaries

- Match only `gh/hosts.yml` with `gh` as the **immediate** parent,
  case-insensitively. The directory may occur under a repository subfolder.
- Do not match generic `hosts.yml`, `github/hosts.yml`, `gh/hosts.yaml`,
  `gh/subdir/hosts.yml`, or near-miss basenames.
- Sample/template/distribution suffixes remain excluded. A backup suffix
  might match another existing generic rule but must not match this cue.
- Existing npm, PyPI, netrc, AWS, Kubernetes, Docker, and Google Cloud cues
  must remain unchanged.
- Users must review any matched file **locally** to determine whether a
  credential actually exists; no automatic remediation or deletion.

## Synthetic acceptance

`codeguard/tests/test_gh_cli_hosts_paths.py` contains five methods:

1. Exact root, conventional, nested and case-variant positive matches.
2. Generic-hosts, near-miss, nested-parent and sample-file exclusions.
3. Existing credential-path classification regression boundaries.
4. Real local Git-index staged-file behavior independent of the working
   tree, SHA-256 path identity, possible confidence and redacted evidence.
5. Deterministic CLI JSON output and post-commit staged-only exclusion.

Only synthetic placeholders in temporary local Git repositories are used.
There are no real credentials, external targets or network requests.

## Validation

From the repository root:

```sh
python -m unittest codeguard.tests.test_gh_cli_hosts_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
```

The pull-request workflow should also run CLI entry-point checks and unit
tests on Python 3.11 and 3.13. Record actual PR-head results before
claiming CI acceptance. The filename-only classifier's false-positive
rate cannot be inferred from synthetic fixtures.

## Remaining Issue #5 work

This is one bounded rule extension, not completion of Issue #5.
Independent false-positive/false-negative evaluation, broader scanner
acceptance, stacked upstream merge/reconciliation and human review
remain required. Do not auto-merge, approve, close issues, enable
default-off content rules, or scan external targets.
