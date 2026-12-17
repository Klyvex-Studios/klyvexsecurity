# Contributing to Klyvex Shield

Thank you for your interest in contributing to **Klyvex Shield**! Klyvex Shield is a deterministic-first, local-first developer security CLI (`codeguard`) and runtime telemetry ecosystem (`runtime/php`, `runtime/node`). Because this repository is security-sensitive software, contributions follow explicit engineering, privacy, licensing, and validation standards.

## 1. Prerequisites & Local Setup

Depending on the components you modify, install the relevant runtimes:

- **Python `>= 3.11`** (required for `codeguard`, schema validation, and cross-language test suites)
- **PHP `>= 8.1`** (required for `runtime/php` and PHP/Node parity tests)
- **Node.js `>= 20.0.0`** (required for `runtime/node` and `.github/scripts` unit tests)
- **Git** (used by CodeGuard Git-metadata and ignore-coverage tests)

### Editable Python Setup

```bash
python -m venv .venv
# Linux / macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1

python -m pip install -e . "jsonschema>=4.23,<5" ruff
```

All three core runtime components (`codeguard`, `runtime/php`, and `runtime/node`) intentionally have **zero third-party runtime dependencies**. Do not add third-party runtime dependencies without an approved architecture discussion.

## 2. Running Test Suites & Quality Checks

Run all relevant checks locally before opening or marking a PR ready for review. Use `python -B` to avoid generating `__pycache__` artifacts during local runs.

### Shared Schemas & Python Suites

```bash
# Validate Draft 2020-12 JSON schemas and representative examples
python -B scripts/validate_schemas.py

# Static syntax & security-relevant lint
python -B -m compileall -q codeguard scripts tests
ruff check --select E9,F63,F7,F82 codeguard scripts tests

# CodeGuard unit & regression tests
python -B -m unittest discover -s codeguard/tests -p "test_*.py" -v

# Shared cross-component, Back to Sender, parity, validation, and release-readiness tests
python -B -m unittest discover -s tests -p "test_*.py" -v
```

### PHP & Node.js Runtime Suites

```bash
# PHP Shield Runtime (syntax + unit tests)
php -l runtime/php/autoload.php
php runtime/php/tests/run_tests.php

# Node.js Shield Runtime (zero-dependency node:test suite)
cd runtime/node && npm test && cd ../..

# GitHub workflow helper script tests
node --test .github/scripts/*.test.cjs
```

### Full Local Quality Gate

To mirror CI locally across schemas, Python, PHP, Node.js, and tracked-artifact checks:

```bash
python -B scripts/comprehensive_quality.py
```

*(Remove the generated `klyvex-quality-results.json` file before committing; never commit local test artifacts.)*

## 3. Branching, Commits & Pull Requests

- **Branch from `main`** with a descriptive name: `feat/...`, `fix/...`, `docs/...`, `test/...`, or `ci/...`.
- **Use concise, clear commit messages** (Conventional Commits style such as `feat(codeguard): ...`, `fix(runtime-node): ...`, `docs(release): ...`).
- **Prefer Draft PRs while iterating:** Open work-in-progress pull requests as **Draft PRs** (`gh pr create --draft`) so heavy CI workflows are not triggered prematurely on incomplete commits. Mark the PR **Ready for review** only once local checks pass.
- **Reference issues explicitly:** Include `Closes #<issue-number>` or `Refs #<issue-number>` in your PR description.
- **Keep PRs focused:** Do not bundle unrelated refactors, reformatting, or speculative rules into a single PR.
- **Never commit generated caches:** Do not commit `__pycache__/`, `*.pyc`, `klyvex-quality-results.json`, or editor swap files.

## 4. Rule Admission & Promotion Criteria

Klyvex Shield follows a strict deterministic rule lifecycle defined in [`docs/RULE_SPECIFICATION.md`](docs/RULE_SPECIFICATION.md) and [`docs/rules/V0_1_RULE_PACK.md`](docs/rules/V0_1_RULE_PACK.md).

Before any new detection rule is accepted (even as experimental/opt-in), it must provide:

1. **Stable rule ID and version** matching `KLY-<AREA>-<NNN>` and SemVer (`0.1.0`).
2. **Explicit scope and coverage boundaries** documenting supported languages, frameworks, evidence required, and known false-negative limits.
3. **Calibrated severity and confidence** respecting [`docs/CONFIDENCE_MODEL.md`](docs/CONFIDENCE_MODEL.md) (never claiming `confirmed` when upstream infrastructure controls could invalidate the conclusion).
4. **Synthetic fixtures only:** Safe (control), vulnerable (trigger), and false-positive regression fixtures must be 100% synthetic — **zero real credentials, live API keys, real customer data, or copied third-party proprietary code**.
5. **False-positive review and secret-redaction tests** proving raw secret values never leak into finding titles, descriptions, evidence, or metadata.

New heuristic or language-aware rules start with `enabled_by_default: false` (`experimental_hold`) until validated against a broader corpus and reviewed for false-positive rate and latency budget.

## 5. Licensing & SPDX Header Policy

- Core Klyvex Shield source code is licensed under the **Mozilla Public License 2.0 (`MPL-2.0`)**. See [`LICENSE`](LICENSE).
- Every new core source file (`codeguard/`, `runtime/php/src/`, `runtime/node/src/`, `scripts/`, `.github/scripts/`) must include an SPDX header at the top of the file:
  - Python: `# SPDX-License-Identifier: MPL-2.0` (on line 2 if line 1 is a `#!/usr/bin/env python3` shebang, otherwise line 1 before the module docstring).
  - PHP: `// SPDX-License-Identifier: MPL-2.0` immediately after `<?php`.
  - JavaScript / CommonJS: `// SPDX-License-Identifier: MPL-2.0` on line 1 (or line 2 after a shebang).
- **Advisory data separation:** Offline vulnerability advisory snapshots under `intelligence/advisories/` are separate **CC-BY-4.0** data files derived from OSV and GHSA. Never embed CC-BY-4.0 advisory tables directly inside MPL-2.0 source code files.

## 6. Security & Privacy Boundaries

Contributors must strictly respect [`docs/SECURITY_BOUNDARIES.md`](docs/SECURITY_BOUNDARIES.md) and [`docs/PRIVACY_MODEL.md`](docs/PRIVACY_MODEL.md):

- **Never commit real secrets:** Do not commit `.env`, private keys (`.pem`, `.key`, `.p12`, `.pfx`, `id_rsa`, `id_ed25519`), cloud credentials, or real tokens — not even in tests.
- **Fail closed:** Reject untrusted symlinks, paths escaping the project root, invalid schemas, non-finite numbers, and malformed configuration instead of silently skipping or reporting clean.
- **Strictly defensive:** Klyvex Shield and its Back to Sender module (`codeguard/back_to_sender.py`) are passive, defensive analysis tools. Contributions that add offensive scanning, external probing, automatic exploitation, or retaliatory ("hack-back") behavior will be rejected.
- **Disclosing vulnerabilities:** If you discover a security vulnerability in Klyvex Shield itself, follow [`SECURITY.md`](SECURITY.md) and use GitHub Private Vulnerability Reporting rather than opening a public issue.
