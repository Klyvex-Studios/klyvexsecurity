# Terraform saved-plan Git filename cues — Issue #5 partial acceptance

## Scope

Git-tracked or staged Terraform saved-plan artifacts can contain sensitive
configuration, resource values, and credentials. This metadata-only extension
of `KLY-GIT-001` recognizes the conventional extensionless filename
`tfplan` and filenames with a nonempty `*.tfplan` suffix (including nested
and case-varied paths). The name alone **does not prove a plan exists or that
it contains secrets**. Findings remain **medium severity / possible confidence**,
with fixed redacted evidence and a SHA-256 digest of the Git path.

The scanner does not open saved plans, invoke Terraform, inspect provider
state, contact cloud services, or emit raw filenames. No network, dynamic
rule loading, or new content inspection is introduced.

## Conservative exclusions and coverage boundaries

A bare `.tfplan` has no nonempty stem and is not flagged. Explicit whole-token
sample/template/fixture/mock/dummy/synthetic stems (e.g.
`example.tfplan`, `prod.sample.tfplan`) and example suffixes
(`plan.tfplan.example`) are excluded. Similar names such as
`prod_sampled.tfplan` remain candidates. Generic `plan.out`,
`terraform.plan`, `plan.json`, and arbitrary `terraform plan -out`
output names cannot be reliably inferred from filenames and are **not**
classified. Excluded sample-named files may still contain real secrets.

Existing Terraform `*.tfstate` (high severity) and `*.tfvars` (medium)
classification is unchanged. This is a review cue, not a vulnerability
confirmation or an independently validated detection rate.

## Synthetic acceptance

`codeguard/tests/test_terraform_plan_paths.py` contains five tests:
1. Conventional saved-plan names, nested paths and case variants.
2. Explicit sample markers, near misses and live-name boundary cases.
3. Existing Terraform, cloud-credential and database classifier compatibility.
4. Git staged-index detection after worktree deletion; deterministic path
   digest, fixed evidence and absence of raw path/content in findings.
5. CLI scan/staged deterministic JSON, sample exclusions, and post-commit
   empty staged-index behavior.

Run from the repository root:

```sh
python -m unittest codeguard.tests.test_terraform_plan_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
```

All fixtures are synthetic placeholders. These checks measure only
predefined classification boundaries; **no real-world false-positive or
false-negative rate has been measured**. Before default-on expansion or
release, evaluate representative authorized repositories and record
independent precision/recall and performance evidence.

## Review and dependency

This is a partial Issue #5 checkpoint stacked on PR #62
(`phase3/codeguard-terraform-variable-paths-issue-5`), which itself depends
on PRs #17–#61. Review only the three-file diff against PR #62.
This PR is **not independently merge-ready** until upstream dependencies
merge and the stack is reconciled. Human review remains required.

No automatic merge, approval, issue closure, Terraform execution, real
credential access, or release-readiness claim.
