# Dotenv template suffix regression (Issue #5)

The default-off Git-index candidate detector excludes known template markers when they form a complete dot-delimited component anywhere after `.env.`. This covers both `.env.example.local` and `.env.production.example`, without excluding similarly named live candidates such as `.env.production.examplex`.

The change is limited to template classification; it does not read working-tree files, change severity, reveal values or paths, or enable the rule. Synthetic regression tests cover positive and negative classification.

## Verified acceptance — October 22, 2026

- Implementation and synthetic tests committed at `3d2ee79d36f7d95df995046d252045bb972a9180`.
- Isolated six-case boundary assertions passed.
- GitHub Actions run [39729765079](https://github.com/Klyvex-Studios/klyvexsecurity/actions/runs/39729765079) succeeded on Python 3.11 and 3.13, including unit tests, schema validation, and CLI entry-point checks.
- Human review remains required. PR #27 is stacked on PR #26 through #17; no independent merge readiness is claimed and Issue #5 remains open.
