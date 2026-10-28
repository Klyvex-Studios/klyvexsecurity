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
