# CodeGuard IPython history filename acceptance — partial Issue #5

## Scope and evidence boundary

KLY-GIT-001 classifies the conventional Git-tracked or staged `.ipython/profile_<name>/history.sqlite` path as **medium severity / possible confidence**. The profile component must match a bounded `profile_` name and be immediately below `.ipython`; nested and case-variant Git paths are supported. This path is used by IPython to persist interactive input in SQLite. A filename alone does **not** establish that a history database contains commands, credentials, or sensitive material.

Detection uses Git path metadata only. It does not read history databases, parse SQLite, execute IPython, contact networks, or emit raw paths or content. Evidence is deterministically redacted using a SHA-256 hash of Git path bytes. Generic `history.sqlite` names outside this conventional path retain the existing database-artifact classification; they are **not** presented as IPython history.

## Synthetic acceptance checks

- Exact default/named profile paths, nested paths, and case variants classify as IPython history.
- Missing `.ipython` directory, malformed/empty profile names, altered history extensions, and sample/template filenames do not receive the IPython-specific cue.
- Generic `history.sqlite` database classification and Ruby IRB history classification remain intact.
- Synthetic staged Git-index fixtures are scanned even after a worktree file is deleted; results remain deterministic and path/content-redacted.
- `scan` and `staged` preserve the specific cue; CI medium/high thresholds are exercised.
- After committing synthetic fixtures, staged-only findings disappear while tracked findings remain.
- Four new synthetic tests; no real secrets or unauthorized repository data.

## False-positive and false-negative limits

An empty or deliberately sanitized IPython history database can still match. Custom `IPYTHONDIR` paths, nonstandard profile directory names, renamed databases, ignored/untracked files, or histories not persisted to SQLite are outside this filename-only cue. This is **not** a credential-leak confirmation or a content scanner. No real-world precision or recall is claimed; authorized-repository false-positive measurements are required before public default-on release.

## Reproduce

```sh
python -m unittest codeguard.tests.test_ipython_history_paths -v
python -m unittest discover -s codeguard/tests -v
python scripts/validate_schemas.py
python -m codeguard scan --project . --format json
```

## Stack and review

This branch is stacked directly on PR #100, starting from head `3547e2552575a0bc5263ff25747447cf953ce123`. It is not independently merge-ready until the upstream PR #17–#100 chain lands and is reconciled. Owner/critical review remains pending. This is a **partial Issue #5 checkpoint**, not a closure.
