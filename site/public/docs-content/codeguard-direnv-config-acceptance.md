# CodeGuard direnv `.envrc` filename acceptance (partial Issue #5)

## Scope and classification

A Git-tracked or staged file with the **exact** basename `.envrc`
(case-insensitive, in any directory) now receives the existing
`KLY-GIT-001` metadata-only review finding with **medium** severity,
**possible** confidence and the fixed pattern
`possible-direnv-config filename`.

direnv can evaluate `.envrc` shell configuration after the user authorizes
it. Some files include local environment values or shell commands, but many
committed files are entirely legitimate. **A filename match is not proof of a
secret, malicious command, credential exposure or unsafe execution.**
The scanner does not execute, parse or read `.envrc`.

The exact-name boundary avoids treating `envrc`, `my.envrc`,
`.envrcx` or `.envrc.local` as this cue. Explicit samples such as
`.envrc.example`, `.envrc.sample`, `.envrc.template` and
`.envrc.dist` remain excluded. Existing `.env` and credential-file
classification is unchanged.

## Security boundaries and false-positive review

Only local Git tracked/staged path metadata is read. No network access,
file-content access, direnv execution, or real credentials are needed.
Findings contain fixed text and SHA-256 path digests rather than raw paths.
Digests are not an anonymity guarantee.

A legitimate committed `.envrc` can produce a false positive. Missing
or nonconventional filenames can produce false negatives. Keep this
filename-only rule at possible confidence and require human assessment
before concluding any data was exposed. No new default-on content rule.

## Synthetic acceptance tests

`codeguard/tests/test_direnv_config_paths.py` includes four tests:

1. Exact basename, nested path and case-folding positives.
2. Sample/near-miss negatives and preservation of prior credential checks.
3. Staged Git-index detection after working-tree deletion, deterministic
   JSON and redaction of filenames and synthetic marker contents.
4. Medium/high CI policy thresholds and committed-versus-staged behavior.

Validation commands:

```sh
python -m unittest codeguard.tests.test_direnv_config_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Dependency and review gate

This is a bounded Issue #5 change, stacked on PR #86 at exact head
`9f1c5592845864fae395b13248849019880ae0fb`. PR #86 depends
on PR #85 and the preceding #17–#84 stack. Review only this
three-file delta. **Not independently merge-ready** until upstream
dependencies land and downstream branches are safely reconciled.

No automatic merge, approval, release, issue closure or production
accuracy claim. Human review and broader authorized false-positive
validation remain pending.
