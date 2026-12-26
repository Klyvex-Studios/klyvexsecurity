# AGENTS.md — AI Coding Agent Guide for Klyvex Security

> **Audience:** Autonomous coding agents (Antigravity, Codex, Claude Code, Cursor, etc.) integrating, running, testing, or reporting issues against **Klyvex Security** (`Klyvex-Studios/klyvexsecurity`).  
> **Homepage:** <https://security.klyvex-studios.tech>  
> **Repository:** <https://github.com/Klyvex-Studios/klyvexsecurity>

Klyvex Security is **deterministic-first, local-first, zero-dependency, and strictly defensive**. Agents must never introduce live network calls into scanning paths, never disable redaction/fail-closed guards, and never upload raw secrets or proprietary source code.

---

## 1. Repository & Codebase Map

| Path | Role & Key Entrypoints |
| --- | --- |
| `codeguard/` | Python CodeGuard CLI (`cli.py`, `core.py`, `watch.py`, `back_to_sender.py`) and bounded scanners in `codeguard/scanners/` (`appsec_sinks.py`, `dependency_inventory.py`, `secret_assignments.py`, `ignore_coverage.py`, `git_paths.py`, `index_blobs.py`, `language_rules.py`, `blob_reader.py`). |
| `runtime/php/` | Zero-dependency PHP Shield Runtime (`ShieldRuntime.php`, `RuleLoader.php`, `EventNormalizer.php`, `FeatureExtractor.php`, `PrivacyRedactor.php`, `CorrelationEngine.php`, `IncidentManager.php`, `RiskScorer.php`, `UpdateClient.php`, `rules/default_rules.json`, CLI `bin/klyvex-security`). |
| `runtime/node/` | Zero-dependency Node.js Shield Runtime matching PHP parity (`ShieldRuntime.js`, `RuleLoader.js`, `EventNormalizer.js`, `FeatureExtractor.js`, `PrivacyRedactor.js`, `CorrelationEngine.js`, `IncidentManager.js`, `RiskScorer.js`, `UpdateClient.js`, `adapters/expressAdapter.js`, `rules/default_rules.json`, CLI `bin/klyvex-security.cjs`). |
| `intelligence/` | Bundled offline rule packs (`rules/klyvex_appsec_v2_30_modules.json`, `rules/owasp_asvs_5_0.json`), dependency advisory index (`advisories/`), classifications, and remediation guidance. |
| `specification/` | Shared JSON Schemas (`finding.schema.json`, `event.schema.json`, `rule.schema.json`, `incident.schema.json`, `risk.schema.json`, `update-manifest.schema.json`). |
| `scripts/` | CI & maintenance scripts (`comprehensive_quality.py`, `run_validation_suite.py`, `validate_schemas.py`, `generate_update_manifest.py`, `distill_rule_pack.py`). |
| `updates/` & `docs/` | Update manifest (`updates/manifest.json`) and release/validation documentation (`docs/`). |

---

## 2. Non-Interactive Installation

Run only the package managers relevant to the target repository:

```bash
# 1) CodeGuard CLI (Python >= 3.11) — from repository root
python -m pip install --disable-pip-version-check -e .

# 2) Node.js Shield Runtime (Node.js >= 20.0.0)
npm install --no-audit --no-fund klyvex-security

# 3) PHP Shield Runtime (PHP >= 8.1)
composer require --no-interaction klyvex-studios/klyvex-security
```

*(Note: `--ignore-scripts` may be added to `npm install` in hardened CI pipelines since `klyvex-security` has zero dependencies and no install scripts.)*

---

## 3. Deterministic CLI Execution & JSON Parsing

### 3.1 CodeGuard CLI (`klyvex`)

Always pass `--format json` when parsing results programmatically:

```bash
# Full project scan (AppSec sinks, Git path metadata, .gitignore coverage, offline dependency advisories)
klyvex scan --project . --format json

# CI gate (exits 2 if any finding severity >= [codeguard].fail_on in .klyvex.toml; default: "high")
klyvex ci --project . --format json

# Git staged changes only (pre-commit / pre-push verification)
klyvex staged --project . --format json

# Single baseline watch cycle (non-blocking)
klyvex dev --project . --once --format json

# Inspect bundled 30-module / OWASP ASVS 5.0 rules or optional BYOK AI status (Coming Soon)
klyvex rules --pack active --format json
klyvex ai --format json
```

**CodeGuard Exit Codes (`codeguard/cli.py`):**

| Exit Code | Constant | Meaning & Agent Action |
| ---: | --- | --- |
| `0` | `EXIT_OK` | Scan succeeded (or `ci` found nothing at/above `fail_on`). Parse JSON stdout. |
| `1` | `EXIT_INTERNAL` | Unexpected internal scanner failure (sanitized stderr). Inspect local environment/report bug if reproducible. |
| `2` | `EXIT_POLICY` | `klyvex ci` detected finding(s) meeting `[codeguard].fail_on`. Parse `findings` from stdout JSON and remediate. |
| `3` | `EXIT_CONFIG` | Invalid `--project` path, symlinked/malformed `.klyvex.toml`, or non-Git directory for `staged`. Fix inputs/config. |
| `4` | `EXIT_UNAVAILABLE` | Reserved for unavailable scanner state. |

**Key JSON Output Fields (`specification/finding.schema.json`):**
- Top-level: `schema_version` (`"0.1.0"`), `mode`, `project_root`, `git_repository`, `staged_file_count`, `scanners` (list of executed scanner names), `findings` (array), `finding_count` (int), `coverage_notice` (string — never treat `0` findings as universal proof of security).
- Per finding: `finding_id`, `rule_id`, `rule_version`, `title`, `description`, `severity` (`informational|low|medium|high|critical`), `confidence` (`confirmed|likely|possible|requires_review`), `scope`, `category`, `location` (`path`, `line`, `column` or `null`), `evidence[]` (`type`, `summary`, optional `value` + `redacted`), `remediation`, `metadata`, `created_at`.

### 3.2 Shield Runtime CLI (`klyvex-security` — Node.js & PHP)

Use `--json` for machine-readable output:

```bash
# Node.js (installed via npm, or `node runtime/node/bin/klyvex-security.cjs` inside this repo)
npx klyvex-security selftest --json
npx klyvex-security check-update --json
npx klyvex-security update --apply --json

# PHP (installed via Composer, or `php runtime/php/bin/klyvex-security` inside this repo)
vendor/bin/klyvex-security selftest --json
vendor/bin/klyvex-security check-update --json
vendor/bin/klyvex-security update --apply --json
```

**Runtime CLI JSON Fields:**
- `selftest --json`: check `ok === true` and `redaction_verified === true` (exit code `0` on pass, `1` on failure).
- `check-update --json`: inspect `status` (`"up_to_date"`, `"update_available"`, etc.), `package`, `current_version`, `latest_version`, `update_command`, `source`, `endpoint`.
- `update --apply --json`: runs dry-run unless `--apply` is passed; check `status`, `dry_run`, `current_version`, `target_version`, and `command`.
- Runtime telemetry hooks include default rules `KLY-RT-001`..`KLY-RT-007` (including IDOR/BOLA `recordResourceAccess` and missing-idempotency `recordStateMutation`).

---

## 4. Strict Privacy & Secret Redaction Policy (MANDATORY)

Before pasting **any** command output, snippet, or reproduction into logs, PRs, or GitHub issues:

1. **NEVER include raw secrets:** No `.env` contents, API keys, passwords, private keys (`-----BEGIN ... PRIVATE KEY-----`), JWTs, session cookies, Bearer tokens, or connection strings with credentials.
2. **NEVER include raw PII or internal network data:** Strip raw IPv4/IPv6 addresses (replace with RFC 5737 test ranges such as `198.51.100.10`), real email addresses (use `user@example.test`), customer names, and production hostnames.
3. **NEVER include proprietary customer code:** Reduce every reproduction to the smallest **100% synthetic** snippet (`5-15` lines) that still triggers the bug or false positive.
4. **NEVER report undisclosed Klyvex Shield vulnerabilities in a public issue:** If you discover an exploitable vulnerability or redaction bypass in Klyvex Shield itself, **STOP** and direct a human maintainer to report privately via **GitHub Private Vulnerability Reporting** (`https://github.com/Klyvex-Studios/klyvexsecurity/security/advisories/new`) per [`SECURITY.md`](SECURITY.md).

---

## 5. Automated Bug & False-Positive Reporting (`gh issue create`)

Blank GitHub issues are disabled (`.github/ISSUE_TEMPLATE/config.yml`). When reporting a reproducible bug or false positive via `gh`, match the exact title prefixes, section headings, and checkbox wording from `.github/ISSUE_TEMPLATE/*.yml` so `.github/workflows/auto-label.yml` (`.github/scripts/auto-label.cjs`) applies the right labels (`bug`, `false-positive`, `triage`, `codeguard`, `runtime:php`, `runtime:node`, `intelligence`, `security-rule`, etc.) automatically.

### 5.1 Report a Bug (aligned with `.github/ISSUE_TEMPLATE/bug_report.yml`)

```bash
gh issue create --repo Klyvex-Studios/klyvexsecurity \
  --title "[Bug]: <concise bug summary>" \
  --body "$(cat <<'EOF'
### Component
CodeGuard CLI

### What happened?
<Clear description of the defect and expected behavior.>

### Steps to Reproduce
1. Run `klyvex scan --project ./synthetic-fixture --format json`
2. Observe `<sanitized error or unexpected JSON output>`

### Environment
- OS: Ubuntu 24.04
- Python / PHP / Node.js version: Python 3.11.x
- Klyvex Shield version or commit SHA: 0.1.0

### Privacy & Secret Redaction Confirmation
- [x] I confirm this report contains NO raw secrets, real credentials, private keys, session tokens, or customer PII.
- [x] I confirm this is not an undisclosed security vulnerability in Klyvex Shield itself.
EOF
)"
```

*(Change `### Component` to one of: `CodeGuard CLI`, `PHP Runtime`, `Node.js Runtime`, `Dependency Intelligence`, `Back to Sender`, `CI & Docs` — note `auto-label.cjs` matches `CodeGuard`, `PHP Runtime` / `runtime/php`, `Node.js Runtime` / `runtime/node`, `Dependency Intelligence` / `advisory`, `Back to Sender`, and `CI & Docs`.)*

### 5.2 Report a False Positive (aligned with `.github/ISSUE_TEMPLATE/false_positive_report.yml`)

```bash
gh issue create --repo Klyvex-Studios/klyvexsecurity \
  --title "[FP]: <RULE_ID> flags <sanitized safe pattern>" \
  --body "$(cat <<'EOF'
### Rule ID & Version
KLY-SESSION-001 (0.1.0)

### Reported Severity & Confidence
high / likely

### Sanitized Minimal Reproduction
```php
// 100% synthetic reproduction; no secrets, URLs, or proprietary code
```

### Why This Case Is Safe
Explain the deterministic mitigation, framework convention, or environment guard present in the code and whether CodeGuard/Runtime can observe it locally.

### Privacy Confirmation
- [x] I confirm this reproduction is sanitized and contains NO raw secrets, credentials, keys, tokens, or PII.
EOF
)"
```

---

## 6. Verification Commands for Repository Contributors

When modifying `Klyvex-Studios/klyvexsecurity` itself, run the full multi-language local validation suite before pushing:

```bash
# 1) PHP Shield Runtime unit tests (PHP >= 8.1)
php runtime/php/tests/run_tests.php

# 2) Node.js Shield Runtime unit tests (Node >= 20)
npm --prefix runtime/node test

# 3) CodeGuard & cross-runtime Python suites (Python >= 3.11)
python -B -m unittest discover -s codeguard/tests -p "test_*.py" -v
python -B -m unittest discover -s tests -p "test_*.py" -v

# 4) Manifest & repository quality checks
python -B scripts/generate_update_manifest.py --check
python -B scripts/comprehensive_quality.py
```
