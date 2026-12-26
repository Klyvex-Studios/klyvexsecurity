# CodeGuard Terraform state filename cues — Issue #5 partial acceptance

## Scope and threat model

Terraform state files and native state backups can contain resource attributes,
configuration outputs, and provider-managed sensitive values. Local Git
metadata-only rule `KLY-GIT-001` now recognizes filenames ending in
`.tfstate` or `.tfstate.backup` with a nonempty prefix (including nested
workspace directories). A matching filename is a **review cue**, not proof of
a secret, actual state data, cloud access, or compromise.

Findings use **high severity / possible confidence**, a SHA-256 digest of the
raw Git path, fixed classification text, and constant redacted evidence.
Neither the scanner nor the synthetic tests open actual Terraform state files,
query providers, run Terraform, inspect real credentials, contact hosts, or
modify infrastructure. No remote backend is scanned. Users should review
suspected state locally, remove unintended tracked copies, review Git history
and rotate credentials only where warranted by verified exposure.

## Boundaries and false-positive considerations

- Positive: `terraform.tfstate`, `production.tfstate`,
  `terraform.tfstate.backup`, and conventional
  `terraform.tfstate.d/<workspace>/terraform.tfstate` paths.
- Negative for this exact cue: `terraform.tfstate.example`,
  `terraform.tfstate.sample`, `terraform.tfstate.lock.info`,
  `terraform.tfstate.json`, `main.tf`, and `terraform.tfvars`.
  Some filenames can independently match existing generic backup rules.
- Native `.tfstate.backup` receives the Terraform-specific classification
  before the existing generic `.backup` classification.
- The filename-only classifier cannot distinguish a real state snapshot from
  an empty file, a mock, or an intentionally safe fixture. It does not
  recognize state under unrelated extensions, inspect remote backends, or
  guarantee detection of all credential exposure.
- Preserve the existing dotenv, Git credential-store, AWS, Kubernetes,
  Docker, Google Cloud, GitHub CLI, database, archive and log cues.

## Synthetic acceptance tests

`codeguard/tests/test_terraform_state_paths.py` provides five tests:

1. State and backup suffixes, root/nested/workspace and case variants.
2. Samples, near misses, non-state Terraform files and lock metadata.
3. Existing artifact classifications and native backup precedence.
4. Staged Git-index detection after worktree deletion, deterministic path
   identity, fixed evidence and no path/content leakage.
5. Deterministic CLI JSON, safe sample exclusion, staged behavior, and
   tracked-versus-staged distinction after committing a fixture.

All fixture contents are synthetic placeholders, not valid state JSON,
cloud keys, tokens, or production data.

## Validation

From the repository root:

```sh
python -m unittest codeguard.tests.test_terraform_state_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
```

The pull-request GitHub Actions workflow also exercises the CLI entry points
on Python 3.11 and 3.13. Record actual PR-head CI results before declaring
them passing. Synthetic tests are **not** a measurement of real-world false
positive/negative rates.

## Stack and remaining acceptance

This bounded Issue #5 extension is stacked on PR #57, and is not
independently merge-ready while upstream PRs remain unmerged. Issue #5 still
requires full scanner acceptance, broader independent false-positive/negative
assessment, human review and safe stack reconciliation. Do not use
`Closes #5`, enable experimental content rules by default, approve/merge
PRs, close issues, or claim production readiness from this checkpoint.
