# Klyvex CodeGuard

CodeGuard is the local-first, pre-runtime developer security component of Klyvex Shield.

## Current status: CLI plus experimental Issue #5 scanners

The pending PR stack contains a **working local-first CLI** in Python 3.11+
and experimental Git-tracked/staged sensitive-path, bounded Git-index and
credential-candidate checks. These checks report review cues with explicit
confidence limits; a filename match does not prove exposed credentials or a
vulnerability. **Zero findings does not establish that a project is secure.**

The scanners have synthetic regression coverage, but representative authorized-
repository false-positive measurements and human/critical review are still
required before public default-on release. See the individual acceptance
documents in `docs/CODEGUARD_*_ACCEPTANCE.md`, including
[IPython history](../docs/CODEGUARD_IPYTHON_HISTORY_ACCEPTANCE.md).

Start with [CodeGuard CLI MVP](../docs/CODEGUARD_CLI_MVP.md) for installation,
commands, example output, configuration, exit codes, and testing.

```bash
python -m pip install -e .
klyvex scan --project .
klyvex staged --project .
klyvex ci --project . --format json
```

The `klyvex dev` command is reserved for incremental watch mode and exits
with a documented unsupported-feature status (4); it does not pretend to monitor
files. CodeGuard uses a stable, local scanner registry and the shared 0.1.0
Finding specification, and it never uploads source code.

## Planned responsibilities

- project discovery and Git-aware staged-file inspection (CLI skeleton implemented)
- Git secret and sensitive-file scanners (Issue #5; experimental checks in pending PRs)
- deployment-artifact and configuration checks
- dependency inventory/advisory checks
- selected supported PHP and Node language-aware rules
- normalized findings with evidence, scope, and confidence
- incremental watch mode (Issue #6)
- deterministic CI exit policy and privacy-safe output

See the [work queue](../docs/WORK_SCHEDULER.md). No candidate rule is
enabled without its evidence specification and fixture-based validation.
