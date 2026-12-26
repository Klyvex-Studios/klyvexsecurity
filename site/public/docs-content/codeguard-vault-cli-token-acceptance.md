# CodeGuard Vault CLI token-helper filename — Issue #5 partial acceptance

## Scope

The metadata-only `KLY-GIT-001` rule reports an **exact** Git-tracked or
staged basename `.vault-token`, at the repository root or beneath a nested
directory, as a **high-severity / possible-confidence review cue**.

HashiCorp Vault CLI token-helper setups may store an authentication token
in a file with this basename. The filename alone **does not establish** that
a valid token, a Vault installation, or a security incident exists.

The rule does **not** inspect file contents, access a Vault server, validate
credentials, make network requests, or expand into generic Vault configs.
It preserves deterministic finding ordering, fixed/redacted evidence, and
SHA-256 path identity without printing the path or any credential value.
The path digest is not a privacy guarantee against dictionary guessing.

## Synthetic boundaries

Positive fixtures: root, nested, and case-varied exact `.vault-token` paths.

Negative fixtures: `vault-token`, `.vault-tokens`, suffix near misses,
`.vault-token.example`, `.vault-token.sample`,
`.vault-token.template`, `.vault-token.dist`, unrelated Vault
configuration files, and backup names. Existing AWS, Kubernetes, Docker,
Google Cloud, Azure, Git, Terraform, and npm cues are regression-checked.

Five tests in `codeguard/tests/test_vault_cli_token_paths.py` cover
filename boundaries, existing classifications, staged index behavior after
worktree deletion, redaction, deterministic JSON, sample exclusion, and
post-commit tracked versus staged behavior. All file contents are synthetic
placeholders, not credentials.

## Validation commands

Run the existing Python 3.11 / 3.13 GitHub Actions matrix and locally, if
the repository is available:

```sh
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
python -m codeguard staged --project . --format json
```

CI results must be recorded in the pull request **after** the workflow
completes; passing synthetic tests does not establish a real-world
false-positive rate or production readiness.

## Safe remediation and limitations

If this cue appears, inspect the affected path **locally**, determine whether
it contains a real credential, remove unintended tracked material, inspect
Git history, and rotate/revoke exposed tokens through an authorized process.
Do not paste a token into an issue, PR, CI log, or remote diagnostic service.

This remains a partial implementation of Issue #5. Its broader acceptance
criteria (including realistic false-positive measurement) are not complete.
Do not enable experimental scanners, auto-merge, approve, or close Issue #5.

## Stack and review

This checkpoint is based on PR #59
(`phase3/codeguard-azure-cli-token-cache-paths-issue-5`) and must target
that branch so reviewers see only the three-file change. Upstream PRs
#17–#59 remain prerequisites until merged and safely reconciled. The
downstream PR is not independently merge-ready.
