# CodeGuard Java/Android keystore Git filename cue — Issue #5 partial acceptance

## Scope

This bounded checkpoint extends existing local-only `KLY-GIT-001` filename
classification to nonempty `*.jks`, `*.jceks`, and `*.keystore` names
(case-insensitive, including nested paths). These formats can contain
Java/Android private or secret keys, but may also hold only public certificates
or a conventional debug signing key. **A filename is not proof of exposure.**
Findings are **medium severity / possible confidence** review advisories.

The scanner examines only local Git tracked/staged filename metadata; it never
opens or parses keystores, requests passwords, accesses the network, decrypts
content, or exports secrets. Findings contain fixed strings and SHA-256 of
the original raw Git path bytes, never the basename/path or file contents.

## Boundaries and false-positive review

- Recognizes `release.jks`, `PROD.JCEKS`, `android/upload.keystore`.
- Requires a nonempty stem; ignores bare `.jks`, `.jceks`, `.keystore`,
  unrelated extensions and conventional `.example`, `.sample`,
  `.template`, `.dist` filename suffixes.
- Public truststores and standard Android debug keystores can be intentionally
  tracked; they still receive a review cue, not a confirmed-secret finding.
- Renamed files, historical Git objects, untracked files, and contents of
  arbitrarily named keystores are outside this filename-only rule.
- Sample suffixes are noise suppression, not proof that the files are safe.
- Review the keystore's intended sharing policy locally before removing it.
  For an actually exposed signing/private key, follow an authorized rotation
  and signing-key recovery plan; do not rotate on filename evidence alone.
- The default high-severity CI threshold does not fail for this medium cue.
  An explicit `[codeguard] fail_on = "medium"` policy does.

## Synthetic acceptance

```sh
python -m unittest codeguard.tests.test_java_keystore_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

Four regression tests cover exact suffixes and near misses, case-insensitive
nested paths, staged-index-only files after worktree deletion, committed versus
staged behavior, deterministic JSON output, SHA-256 path identity, redaction,
and configurable medium-threshold CI policy. No real credentials or keystore
parsing are used. Synthetic coverage does not measure real-world false-positive
or false-negative rates.

## Stack and review

This dedicated branch starts from the exact PR #68 head
`afa61d8dddea308633cfcc17ceec77fb9f50f373` and targets
`phase3/codeguard-keepass-kdbx-paths-issue-5` (PR #68), which itself depends
on PR #67 and the upstream #17–#66 stack. Review only this three-file diff.
The PR is **not independently merge-ready** until upstream dependencies land
and any review changes are reconciled safely. This is partial Issue #5; do
not use `Closes #5`. No auto-merge, approval, issue closure or release.
