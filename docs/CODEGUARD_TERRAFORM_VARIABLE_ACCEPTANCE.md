# Terraform variable-file Git cues — Issue #5 partial acceptance

## Scope and risk

CodeGuard metadata-only rule `KLY-GIT-001` recognizes Git-tracked or staged
Terraform variable files with a nonempty stem and the standard `.tfvars` or
`.tfvars.json` suffixes. Examples include `terraform.tfvars`,
`production.tfvars`, `dev.auto.tfvars`, and `prod.auto.tfvars.json`.
Variable files **may** contain credentials or sensitive infrastructure inputs,
but are often deliberately committed with non-secret values.

This is a **medium-severity / possible-confidence** filename review cue,
not proof of a secret or breach. Existing `*.tfstate` and
`*.tfstate.backup` cues remain high severity; generic Terraform
configuration `*.tf` is not flagged by this rule. Existing example,
sample, template and dist suffixes are excluded. Conventional sample
**stem tokens** (such as `example.tfvars`, `prod.sample.tfvars`, and
`sample.auto.tfvars.json`) are also excluded when the marker is a whole
dot/underscore/hyphen-delimited token. Similar-looking live names such as
`prod_sampled.tfvars` and `test.tfvars` remain review candidates. Other
backup rules may independently classify backups.

**Tradeoff:** A sample-named file can still contain a real secret; this
filename-only suppression reduces noisy review cues but does not establish
that excluded files are safe. An independent content-validation strategy
and representative false-positive/false-negative measurements remain
necessary before asserting production-grade coverage.

The scanner reads only Git filename metadata, never Terraform variable
contents, credentials, provider state, remote backends, or cloud APIs.
Evidence is fixed and redacted. A SHA-256 Git-path digest supports
deterministic identity, although a path hash may be guessed using a
dictionary of common filenames. No new experimental content rule is enabled.

## Synthetic acceptance

`codeguard/tests/test_terraform_variable_paths.py` contains six tests:

1. Positive standard suffixes, nested locations and case variants.
2. Empty stems, near misses, sample suffixes and unrelated Terraform files.
3. Whole-token sample **stem** suppression and live near-miss retention.
4. Regression compatibility for state, AWS, Docker, GCP, Vault and database cues.
5. Staged-index detection after worktree deletion, redaction and stable path hash.
6. Deterministic JSON, both sample naming conventions, staged-versus-committed behavior.

All file contents are synthetic placeholders, not Terraform plans or real
secrets. These tests verify bounded classifier behavior but **do not**
measure real-world false-positive or false-negative rates. A filename-only
rule cannot determine whether variable values are actually sensitive.

## Validation and remediation

Run from repository root:

```sh
python -m unittest codeguard.tests.test_terraform_variable_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
```

Inspect flagged paths locally; if sensitive values were committed, remove
unintended tracked copies, review history and rotate/revoke exposed
credentials through authorized channels. Do not paste values into issues,
CI logs or external services.

## Dependency and review gate

This is a partial Issue #5 checkpoint stacked on PR #61
(`phase3/codeguard-gcloud-sdk-credential-db-paths-issue-5`). PRs #17–#61
remain upstream. Review the three-file diff against PR #61 only.
The downstream PR is **not independently merge-ready** until upstream
branches merge and the stack is reconciled. Human review, broader independent
false-positive analysis and full Issue #5 acceptance remain pending.
No automatic approval, merge, issue closure or release claim.
