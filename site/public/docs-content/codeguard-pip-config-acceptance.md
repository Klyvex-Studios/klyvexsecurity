# CodeGuard pip package-index config filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 recognizes Git-tracked or staged files named `pip.conf` or `pip.ini` directly inside a directory named `pip` or `.pip` (including conventional `.config/pip/pip.conf`). The finding is **medium severity / possible confidence**. pip configuration may contain authenticated package-index URLs, but a filename match does **not** prove credentials are present or usable.

This is a Git filename-only review cue: it never reads configuration contents, follows URLs, invokes pip, contacts package registries, or exposes paths or secrets. Paths are represented by deterministic SHA-256 digests of original Git path bytes. Case-variant and nested Git paths are recognized; exact directory/basename boundaries avoid treating arbitrary `pip.conf` files as credential evidence.

## Synthetic acceptance checks

- Conventional `.config/pip/pip.conf`, `.pip/pip.conf`, and `pip/pip.ini` paths, nested paths and case variants receive the specific cue.
- Root-level/generic `pip.conf`, altered directory/basename, and sample/template/dist files do not receive this cue.
- Existing npm credential-dotfile and IPython history classifications remain unchanged.
- Staged Git-index paths remain detectable after worktree deletion; outputs are deterministic and path/content-redacted.
- `scan` and `staged` retain the expected finding IDs; `ci` medium/high thresholds are verified.
- Committing synthetic fixtures clears staged-only findings but retains tracked findings.
- Four synthetic tests; no real credentials, external calls or unauthorized repository data.

## False-positive and false-negative limits

Many pip configs contain only harmless preferences or public indexes. Generic `pip.conf` files outside the conventional directory, renamed files, ignored/untracked files, environment-variable-only index settings, and alternative configuration locations are not covered by this specific cue. The generic scanner may classify some other filenames separately. No real-world precision/recall claim is made; representative authorized-repository false-positive measurement and human/critical review are required before public default-on release.

## Reproduce

```sh
python -m unittest codeguard.tests.test_pip_config_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Stack and review

This branch starts from PR #101 head `0cbfbb1a9754572476252cf30000014c0c4d4624` and targets `phase3/codeguard-ipython-history-path-issue-5`. It depends on the entire upstream PR #17–#101 chain, is not independently merge-ready, and is a **partial Issue #5 checkpoint** only. No issue closure or release authorization is implied.
