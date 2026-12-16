# CodeGuard GitLab glab CLI configuration filename — partial Issue #5

## Scope and authoritative source

KLY-GIT-001 recognizes a Git-tracked or staged path whose final two components are exactly `glab-cli/config.yml`, including the conventional `.config/glab-cli/config.yml` location, nested copies and case variants.

GitLab's official CLI documentation states that `glab auth login` normally uses an operating-system keyring, but falls back to plaintext credentials in the global configuration file when a keyring is unavailable or `--insecure-storage` is used:

- https://docs.gitlab.com/cli/auth/login/
- https://docs.gitlab.com/cli/configuration/

A filename match is **medium severity / possible confidence** only. It does **not** prove that the file contains credentials, that credentials are plaintext, or that any credential is valid or leaked. No YAML, Git blob, worktree content, token or network resource is read. Finding metadata uses a SHA-256 digest of the original Git path bytes, not the raw path. Hashes of predictable paths should not be treated as anonymous.

## Synthetic acceptance criteria

- Exact `glab-cli/config.yml` trailing components match with nested directories and case variations.
- Generic `config.yml`, unrelated parents, partial names, backups and example/sample/template suffixes do not trigger this specific cue.
- Existing GitHub CLI `gh/hosts.yml` and Dart pub credential-path classifications are preserved.
- Staged index metadata remains detectable after the worktree file is deleted.
- Stable finding IDs and path digests, repeatable CLI output, and absence of synthetic marker or raw path strings are checked.
- `scan` and `staged` surface findings; `ci` fails at medium and passes at high.
- After committing the synthetic fixtures, staged-only findings disappear while tracked findings remain.

## False-positive/negative and privacy boundaries

A glab configuration may be harmless or store credentials exclusively in the OS keyring. This rule intentionally reports only possible exposure. It does not cover overridden `GLAB_CONFIG_DIR` layouts unless the path still ends in `glab-cli/config.yml`, renamed files, untracked/ignored files, environment-injected tokens, or contents of otherwise ordinary YAML files. No real-world false-positive rate has been measured. Authorized-repository validation and human/critical review are required before a default-on public claim.

## Reproduce

```sh
python -m unittest codeguard.tests.test_glab_cli_config_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Stacked dependency and release boundary

This is one bounded partial Issue #5 checkpoint, based on PR #112 head `801d53f5003702afed074e70ab8cabfa4b3f3518`. It targets `phase3/codeguard-dart-pub-credential-paths-issue-5`, depends on PRs #17–#112, and is **not independently merge-ready**. It does not close Issue #5 or authorize approval, merge, release or exposure of real credentials.
