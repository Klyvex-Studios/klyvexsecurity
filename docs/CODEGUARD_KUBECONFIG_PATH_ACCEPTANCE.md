# CodeGuard Kubernetes kubeconfig filename cue — partial Issue #5

## Scope and dependency

This bounded checkpoint extends the local-only, deterministic, **metadata-only**
`KLY-GIT-001` Git path classifier to identify an exact `.kube/config`
immediate-parent/basename combination, at the repository root or in a nested
directory. This PR is **stacked on PR #51** and depends on upstream PRs
#17–#51. Review its diff against the PR #51 branch, **not** `main`.

A conventional Kubernetes kubeconfig may contain authentication material or
references to external credential providers. The filename alone is **not**
proof of a leaked credential or of a vulnerable deployment. Classify as
**high severity / possible confidence**, not confirmed. The finding exposes
only the existing SHA-256 path digest and the fixed pattern
`possible-kubeconfig filename`, never raw path bytes or file contents.

The match is intentionally narrow: `.kube/config`,
`nested/.kube/config` and case variants qualify. Do not newly match
`config`, `kube/config`, `.kube/config.yaml`, `.kube/config.example`,
`.kube/config.sample`, `.kube/config.template`, `.kube/config.dist`,
`.kube/nested/config`, or generic configuration files. Generic backup
filename rules may still independently match `.bak` files. Existing AWS
shared-credentials and exact credential-dotfile rules remain unchanged.

No source file contents are opened by this classifier, no real credentials
or cluster access are used, no network calls are made, and no experimental
rule is enabled by default.

## Synthetic acceptance checklist

- [x] Exact root, nested, and case-variant path classification.
- [x] Generic-config, sample/template, and near-miss exclusions.
- [x] AWS shared-credentials and credential-dotfile regressions.
- [x] Git staged-index metadata detection despite worktree deletion.
- [x] CLI JSON deterministic/redacted output and post-commit staged-only boundary.
- [ ] Human review and upstream merge/reconciliation.

All fixtures use synthetic filenames and dummy strings. These tests establish
the stated *fixture boundaries*, **not** real-world false-positive rates or
the safety of arbitrary kubeconfig content.

## Validation commands

Run from repository root:

```sh
python -m unittest codeguard.tests.test_kubeconfig_path
python -m unittest discover -s codeguard/tests -p 'test_*.py'
python scripts/validate_schemas.py
python -m codeguard --help
```

Record the GitHub Actions run, tested head SHA, and acceptance outcome in the
PR body. Do not use `Closes #5`: this change alone does not complete Issue #5.
