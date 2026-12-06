# CodeGuard CLI skeleton (Issue #4)

This checkpoint implements CLI **orchestration**, not malware scanning or vulnerability detection.
No detectors are registered by default. An empty result is **not** evidence that a
repository is safe. The first Git/secret scanners are tracked in Issue #5.

## Installation and usage

Requires Python 3.11+; no AI key, network, telemetry or hosted service required.

```bash
python -m pip install -e .
klyvex scan --project /path/to/project
klyvex scan --project /path/to/project --format json
klyvex staged --project /path/to/git-repo
klyvex ci --project /path/to/project --format json
klyvex dev --project /path/to/project
```

An alternative without installation is `python -m codeguard scan` from the
repository root.

- `scan`: resolves a project root, loads optional configuration, runs registered
  scanners, prints coverage and findings.
- `staged`: uses the local Git index and counts staged added/copied/modified/
  renamed paths. **No staged content is scanned yet.**
- `ci`: uses the same collection engine and applies `fail_on` when validated
  findings exist. This is only useful after detectors are added.
- `dev`: intentionally returns exit code 4, because incremental watch mode is
  not implemented until Issue #6. No fake watcher, polling loop or "protected"
  indication is provided.

## Project discovery and configuration

Git projects resolve to the enclosing Git worktree root via local `git rev-parse`.
Non-Git projects resolve to the nearest ancestor containing `.klyvex.toml`,
`package.json`, `composer.json` or `pyproject.toml`, or the supplied directory
if no marker is present. `--project` must identify an existing directory.

At the resolved project root, create an optional `.klyvex.toml`:

```toml
[codeguard]
fail_on = "high"
```

Allowed values: `informational`, `low`, `medium`, `high`, `critical`.
Unknown keys, malformed configuration (including invalid UTF-8), and symlinked
`.klyvex.toml` files (including dangling symlinks) are rejected as sanitized
configuration errors (exit 3). No plugins or code are imported from this file.

## Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | Execution successful; not a guarantee of safety |
| 1 | Internal scanner failure (sanitized message, including generator errors) |
| 2 | CI severity threshold exceeded |
| 3 | Invalid project, config, staged context, or finding contract |
| 4 | Feature deliberately not implemented (`dev`) |

## Finding contract

A scanner is registered in-process using `ScannerRegistry.register(Scanner(...))`.
It is not dynamically loaded from a project-controlled config or dependency.
Each scanner returns evidence-redacted findings compatible with
`specification/finding.schema.json` (`schema_version=0.1.0`, rule ID,
severity, confidence, scope, evidence and a timestamp). Duplicate IDs or
invalid structure fail the run rather than silently succeeding.

The Finding boundary rejects unexpected keys, invalid locations, invalid
timestamps, control characters, non-JSON values and recognizable credential-like
strings. String-valued evidence is never emitted unredacted; when evidence has
`redacted = true`, its original value must first satisfy the shared schema's
primitive value types (string, number, boolean, or null), before being replaced
with `<redacted>`. Arrays, objects, and non-finite numbers are rejected. Metadata is recursively validated, and presentation failures return
a sanitized error instead of a traceback.

**Privacy limitation:** pattern checks cannot recognize every possible secret.
Future scanners must supply fixed, non-sensitive titles and summaries, never
put source snippets or credential values in arbitrary metadata or file paths,
and validate their own redaction with dedicated synthetic fixtures. The
orchestrator's safeguards are a second line of defense, not a substitute for
rule-specific privacy tests.

Terminal output escapes ASCII controls, Unicode format controls (including bidirectional markers), and Unicode line separators in displayed paths and finding text. This prevents misleading terminal and CI-log rendering without modifying the JSON finding contract.

The output sorts scanner names and findings deterministically. This is a
local-first skeleton with no network endpoints, source upload, autonomous
policy decisions, raw credential printing, or SAST/data-flow analysis.

### Limitations and follow-up

- No real findings until the dedicated scanners are implemented and tested.
- Real scanner evidence needs rule-specific secret-redaction validation.
- No file/line coverage metrics, suppression, rule update feed, or CI export
  formats beyond JSON/text.
- Full watch mode and incremental rescans remain Issue #6.
- Supported PHP/Node vulnerabilities are not automatically detected.

Timestamps in findings use RFC 3339 with an explicit timezone; optional fractional seconds are supported (for example `2026-10-11T12:34:56.123Z`).

## Local validation

```bash
python -m unittest discover -s codeguard/tests -v
python -m codeguard scan --project . --format json
python scripts/validate_schemas.py
```

For the last command install the existing schema validator dependency:
`python -m pip install "jsonschema>=4.23,<5"`.
