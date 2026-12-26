# Terraform CLI configuration filename cues — Issue #5 partial acceptance

## Scope and evidence boundary

Terraform CLI configuration can contain registry or service credentials, but
may also contain entirely non-sensitive CLI preferences. The local, deterministic,
metadata-only `KLY-GIT-001` scanner now flags the **exact** conventional
Unix/macOS `.terraformrc` and Windows `terraform.rc` basenames when they are
Git-tracked or staged, including nested paths and case variants.

Findings are **medium severity / possible confidence**, never a confirmed
credential leak. They contain only fixed, redacted evidence, a fixed pattern
label, and a SHA-256 digest of the Git path. Neither file contents nor raw
filenames are emitted. No Terraform invocation, cloud/network request,
dynamic rule loading, or credential validation occurs.

## False-positive / false-negative boundaries

The check deliberately avoids broad `*.rc` patterns, `my.terraformrc`,
`terraform.rcx`, and explicitly sample-suffixed files such as
`.terraformrc.sample` or `terraform.rc.template`. A sample-named file
could still contain real credentials; the exclusion is not a safety guarantee.
Users can configure a custom CLI config path via `TF_CLI_CONFIG_FILE`, which
cannot be inferred reliably from a filename-only scan and is not covered.
The existence of either conventional filename does not imply a token exists.

If a candidate is reported, inspect it **locally** and determine whether
credentials were committed. Remove unintended sensitive material from Git,
rotate any actually exposed credentials, and review history as appropriate.

## Synthetic acceptance

`codeguard/tests/test_terraform_cli_config_paths.py` provides five tests:

1. Exact Unix/macOS and Windows names, nested paths, and case variants.
2. Near misses and explicit sample/template suffixes.
3. Compatibility with existing Terraform state/variable/plan and cloud
   credential filename classifications.
4. Staged Git index detection after worktree deletion, path hashing, fixed
   evidence and redaction.
5. Deterministic CLI scan/staged JSON, sample exclusions and post-commit
   staged-index behavior.

Run from the repository root:

```sh
python -m unittest codeguard.tests.test_terraform_cli_config_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
```

All fixtures use synthetic placeholder content. They verify defined
classification boundaries only. **No real-world false-positive/negative
rate, recall, or production performance claim is made.** Independent
authorized validation remains required before broader enforcement.

## Review stack and non-goals

This bounded Issue #5 checkpoint is stacked directly on PR #63
(`phase3/codeguard-terraform-plan-artifact-paths-issue-5`), which depends
on PRs #17–#62. Review only this branch's three-file diff against PR #63.
It is **not independently merge-ready** until upstream PRs merge and the
stack is safely reconciled. Human review remains required.

No automatic merge, approval, issue closure, real secrets, cloud operations,
Terraform execution, or release-readiness assertion.
