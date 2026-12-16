# Staged Git inventory fail-closed acceptance — partial Issue #5

## Scope

The staged filename reader treats Git's NUL-delimited output as untrusted local metadata. A malformed stream must not be silently normalized into a partial list, because that could produce a false clean scan.

This checkpoint adds synthetic unit coverage for three malformed cases:

- a non-empty stream without its terminating NUL;
- an empty record between filenames;
- a leading empty record before the first filename.

All cases must raise the fixed, sanitized `Malformed local staged-path inventory.` error.

## Security boundary

This test does not read file contents, secrets, symlink targets, merge blobs, remote repositories, or Git history. It only validates the parser's fail-closed behavior.

## Validation

Required PR-head validation:

```sh
python -m unittest codeguard.tests.test_staged_inventory_fail_closed -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
```

This is a partial Issue #5 acceptance checkpoint. Critical review, authorized false-positive measurement, and stacked integration remain pending.

## Copilot-independent validation extension (November 2026)

After Copilot requested stronger acceptance assertions, the three synthetic
malformed-inventory tests were changed to assert the **exact**, sanitized
exception message rather than a substring. The PR also now changes
`.github/workflows/codeguard-cli-tests.yml` to add explicit independent
quality gates on **both Python 3.11 and 3.13**:

- `python -m pip check` for installed dependency conflicts;
- `python -m compileall -q codeguard scripts` for syntax/import-source
  compilation without invoking application code;
- pinned `ruff==0.17.3` and
  `ruff check --select E9,F63,F7,F82 codeguard scripts` for high-confidence
  syntax and runtime-name problems;
- immutable SHA pins on the external checkout and Python setup actions.

These checks supplement—not replace—the existing schema checks, full
CodeGuard regression suite and CLI scan/ci smoke tests. The added pinned
third-party static analyzer changes the CI supply-chain review surface; it
must receive human critical review and pass on the **exact PR head** before
stack integration. The workflow changes do **not** switch on production
scanners, inspect secrets or symlinks, or prove the fully integrated model
safe. PR #117's parent integration, representative authorized
false-positive measurement, and human security review remain outstanding.
