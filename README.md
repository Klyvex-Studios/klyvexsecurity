# Klyvex Security (Klyvex Shield)

**Klyvex Security** (**Klyvex Shield**) is a deterministic-first, local-first developer security and defensive incident-intelligence ecosystem for web applications.

- **Website:** <https://security.klyvex-studios.tech>
- **AI Coding Agents:** See [`AGENTS.md`](AGENTS.md) for non-interactive CLI execution, JSON parsing, strict privacy redaction, and automated `gh issue create` reporting.

Klyvex Shield operates **locally without requiring a Klyvex-managed server, live network calls, or AI API keys**. Core security findings, runtime correlation, risk scoring, and incident timelines are produced strictly from explicit, reproducible rules and shared Draft 2020-12 JSON schemas (`specification/`).

## Components (v0.1)

| Component | Path | Runtime Requirements | Third-Party Runtime Dependencies | Status |
| --- | --- | --- | --- | --- |
| **Klyvex CodeGuard CLI** | `codeguard/` | Python `>= 3.11`, Git | **None (0)** | v0.1 Ready (default scanners) / Experimental opt-in rules |
| **PHP Shield Runtime** | `runtime/php/` | PHP `>= 8.1` | **None (0)** | v0.1 MVP Ready |
| **Node.js Shield Runtime** | `runtime/node/` | Node.js `>= 20.0.0` | **None (0)** | v0.1 Ready (100% PHP parity verified) |
| **Passive Back to Sender** | `codeguard/back_to_sender.py` | Python `>= 3.11` | **None (0)** | v0.1 Ready (strictly passive/defensive) |
| **Offline Intelligence** | `intelligence/` | Local JSON snapshots | **None (0)** | v0.1 Compact OSV + GHSA bundle (`CC-BY-4.0`) |
| **Shared Schemas** | `specification/` | JSON Schema Draft 2020-12 | **None (0)** | v0.1 Frozen (`0.1.0`) |

---

## Quick Start

### 1. CodeGuard CLI (Python `>= 3.11`)

```bash
# Install editable local CLI (zero runtime dependencies)
python -m pip install -e .

# Run a full project scan (text or deterministic JSON)
klyvex scan --project . --format text
klyvex scan --project . --format json

# Inspect only Git-staged changes (ideal for pre-commit hooks)
klyvex staged --project . --format json

# Run with policy-based CI exit status (uses [codeguard].fail_on)
klyvex ci --project . --format json

# Inspect bundled AppSec / ASVS reference packs & active rules
klyvex rules --pack active --format json
klyvex rules --pack 30-modules --category authorization --format json

# Optional BYOK AI / cloud deep triage status (Coming Soon; local core needs 0 keys)
klyvex ai --format json

# Incremental local watch mode (baseline + debounced single-file rescans)
klyvex dev --project . --once --format json
klyvex dev --project . --interval 0.5 --debounce 0.25
```

#### Configuration (`.klyvex.toml`)

Place an optional, non-symlink `.klyvex.toml` at your project root. Invalid or unknown keys fail closed with exit code `3`.

```toml
[codeguard]
# Allowed values: "informational", "low", "medium", "high" (default), "critical"
fail_on = "high"
```

#### CLI Exit Codes

| Exit Code | Constant | Meaning |
| ---: | --- | --- |
| `0` | `EXIT_OK` | Scan completed (or `ci` found no findings at or above `fail_on`). |
| `1` | `EXIT_INTERNAL` | Unexpected internal scanner failure (sanitized stderr message). |
| `2` | `EXIT_POLICY` | `klyvex ci` found one or more findings at or above `[codeguard].fail_on`. |
| `3` | `EXIT_CONFIG` | Invalid project path, malformed/symlink `.klyvex.toml`, or invalid staged Git state. |

### 2. PHP Shield Runtime (`klyvex-studios/klyvex-security`, PHP `>= 8.1`)

Install via Composer (or use `runtime/php/autoload.php` directly):

```bash
composer require klyvex-studios/klyvex-security

# Check for package & intelligence updates via the HTTPS update endpoint
vendor/bin/klyvex-security check-update
vendor/bin/klyvex-security update --apply
```

```php
<?php
require_once __DIR__ . '/vendor/autoload.php'; // or __DIR__ . '/runtime/php/autoload.php'

use Klyvex\Shield\ShieldRuntime;
use Klyvex\Shield\Storage\InMemoryStorageAdapter;
use Klyvex\Shield\UpdateClient;

$runtime = new ShieldRuntime([
    'application_id' => 'my_php_app',
    'hmac_key'       => getenv('KLYVEX_HMAC_KEY'), // >= 16 bytes, fail-closed
    'storage'        => new InMemoryStorageAdapter(),
]);

$result = $runtime->recordLoginFailure([
    'source'  => $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1',
    'account' => 'user@example.test',
    'route'   => '/login',
    'method'  => 'POST',
]);
// Raw IP/email/tokens are pseudonymized or stripped; deterministic risk & incidents returned.
```

Run the PHP runtime test suite:

```bash
php runtime/php/tests/run_tests.php
```

### 3. Node.js Shield Runtime (`klyvex-security`, Node.js `>= 20.0.0`)

Install via npm:

```bash
npm install klyvex-security

# Check for package & intelligence updates via the HTTPS update endpoint
npx klyvex-security check-update
npx klyvex-security update --apply
```

```js
'use strict';
const { ShieldRuntime, InMemoryStorageAdapter, UpdateClient } = require('klyvex-security');
const { createExpressAdapter } = require('klyvex-security/express');

const runtime = new ShieldRuntime({
  application_id: 'my_node_app',
  hmac_key: process.env.KLYVEX_HMAC_KEY, // >= 16 bytes, fail-closed
  storage: new InMemoryStorageAdapter(),
});

const result = runtime.recordLoginFailure({
  source: '127.0.0.1',
  account: 'user@example.test',
  route: '/login',
  method: 'POST',
});
```

Run the Node.js runtime test suite and cross-language PHP/Node parity suite:

```bash
cd runtime/node && npm test && cd ../..
python -B -m unittest tests/test_node_php_parity.py -v
```

See [`docs/PHP_NODE_PARITY_REPORT.md`](docs/PHP_NODE_PARITY_REPORT.md) for the verified 10-scenario PHP/Node equivalence report.

---

## Local HTML dashboard

Run a single scan and open the resulting HTML file in a browser. PowerShell users can use the following command.

```powershell
python -m codeguard scan --project . --format html | Out-File -Encoding utf8 klyvex-report.html
```

In a POSIX shell, use `klyvex scan --project . --format html > klyvex-report.html`.
The report groups findings by severity and rule, shows review steps and displays the local advisory snapshot age when dependency inventory runs. It suggests a refresh after 30 days. This reminder leaves the snapshot expiry policy unchanged. The report contains no source excerpts, evidence or file paths and makes no network requests. Keep the summary private and use JSON locally for individual locations.

The `staged` and `ci` commands also accept HTML output. CI preserves its policy exit code. In a pipeline, capture stdout directly and check the scanner exit status. Use text or JSON for continuous watch mode.

## Local validation

Install the optional QA dependencies with `python -m pip install -e ".[qa]"`. With Git, Node.js, npm and PHP available on PATH, run `python -B scripts/comprehensive_quality.py`. The CLI smoke tests use the active Python interpreter and the checked-out module. The Windows CodeGuard integration suite has a one-hour limit because it starts many Git processes.

See the [current validation summary](docs/VALIDATION_CURRENT.md) for results across 20 static and seven runtime rules. These labeled cases measure synthetic coverage. Independent real-world accuracy remains unmeasured.

## Scanners & Rule Coverage

CodeGuard ships **20 static rules** (`10` default-on across Git, offline dependency advisories, and high-signal AppSec sinks + `10` opt-in/experimental) and Shield Runtime ships **7 deterministic runtime rules** (`KLY-RT-001`..`007`), with [current validation results](docs/VALIDATION_CURRENT.md):

| Area | Rules | Default CLI Registration | Notes |
| --- | --- | --- | --- |
| **Git Sensitive Paths & Artifacts** | `KLY-GIT-001` | Default-on (`scan`, `staged`, `ci`, `dev`) | Metadata-only filename classification (`path_sha256` only; never emits raw paths or file contents). |
| **Git Ignore-Policy Coverage** | `KLY-GIT-002` | Default-on (`scan`, `ci`, `dev`) | Evaluates 8 fixed `.env` probes against tracked, clean `.gitignore` files. |
| **Git-Index Secret Assignments** | `KLY-GIT-003` | Opt-in (`experimental_hold`) | Bounded Git-index blob assignment checks with redaction (`codeguard/scanners/secret_assignments.py`). |
| **Offline Dependency Advisories** | `KLY-DEP-001`, `KLY-DEP-002`, `KLY-DEP-003` | Default-on (`scan`, `ci`, `dev`) | Zero-network matching against SHA-256-verified OSV/GHSA snapshot (`npm`, `Packagist`, `PyPI`); fail-safe staleness/parse/unsupported notices. |
| **AppSec Sinks & Hygiene** | `KLY-TLS-001`, `KLY-CORS-001`, `KLY-DESER-001`, `KLY-CRYPTO-001`, `KLY-ORM-001` | Default-on (`scan`, `staged`, `ci`, `dev`) | High-signal checks for disabled TLS verification, wildcard CORS + credentials, unsafe `unserialize`/`pickle`/`yaml.load`, weak PRNG/MD5 passwords, and raw ORM SQL interpolation (`codeguard/scanners/appsec_sinks.py`). |
| **Language & Framework Rules** | `KLY-SESSION-001`, `KLY-SESSION-002`, `KLY-FILE-001`, `KLY-FILE-002`, `KLY-SQL-001`, `KLY-XSS-001`, `KLY-CSRF-001`, `KLY-RATE-001`, `KLY-CODE-001` | Opt-in (`enabled_by_default = False`) | Bounded single-file checks (`256 KiB`/file, `5,000` files max); explicit Laravel & Express adapters for CSRF/rate-limit. See [`docs/CODEGUARD_LANGUAGE_RULES.md`](docs/CODEGUARD_LANGUAGE_RULES.md). |
| **Shield Runtime Rules (PHP & Node)** | `KLY-RT-001` .. `KLY-RT-007` | Default-on in `ShieldRuntime` | Bounded sliding-window correlation for auth brute force, authz denials, admin auth abuse, malformed bursts, session anomalies, BOLA/IDOR distinct-resource scraping (`KLY-RT-006`), and missing-idempotency mutation bursts (`KLY-RT-007`). |
| **BYOK AI / Cloud Deep Analysis** | — | Coming Soon (`klyvex ai`) | Optional Bring-Your-Own-Key LLM cross-file taint triage and server-side scoring (`https://security.klyvex-studios.tech`); never required for local core. |

## Passive Back to Sender Defensive Analysis

`codeguard/back_to_sender.py` implements **strictly passive, local, deterministic defensive analysis** over normalized Klyvex runtime events and incidents:

- Tamper-evident evidence preservation (`evidence_sha256`, `bundle_sha256`) with deep secret/PII redaction and hard memory bounds (`10,000` events, `1,000` incidents).
- Chronological timeline reconstruction with operational phase labels.
- Pseudonymous activity clustering (`pseudonymous_behavioral_grouping` — never claims real-world identity attribution).
- Observable defensive indicators separating confirmed telemetry from behavioral heuristics.
- Sanitized JSON and Markdown case reports.
- Optional **offline dry-run** replay planner (`network_execution_enabled = False`) strictly gated to explicitly authorized local/private/reserved staging environments.

**Explicit non-goal:** Back to Sender performs zero network I/O and never scans, probes, exploits, or retaliates against any external source. See [`docs/BACK_TO_SENDER_ANALYSIS.md`](docs/BACK_TO_SENDER_ANALYSIS.md).

---

## Supported Language, Framework & Ecosystem Matrix

| Surface | Supported in v0.1 | Explicitly Unsupported / Out of Scope in v0.1 |
| --- | --- | --- |
| **CodeGuard CLI & Git Scanners** | Any Git repository (cross-platform Linux, macOS, Windows); Python `>= 3.11` | Non-Git SCMs (Mercurial, SVN), full Git history rewriting |
| **Dependency Advisories** | `npm` (`package-lock.json`, `package.json`), `Packagist` (`composer.lock`, `composer.json`), `PyPI` (`requirements.txt`, `pyproject.toml`) | Cargo, Go, Maven/Gradle, Bundler, NuGet, `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock` (explicitly surfaced via `KLY-DEP-003`) |
| **Language Rules (Opt-In)** | PHP, JavaScript, TypeScript; explicit framework adapters for **Laravel** and **Express** (`KLY-CSRF-001`, `KLY-RATE-001`) | Whole-program interprocedural AST/CFG taint analysis; Symfony, Fastify, NestJS, Django, Rails (reported as unsupported rather than guessed) |
| **Shield Runtime** | PHP `>= 8.1` (`runtime/php`), Node.js `>= 20.0.0` (`runtime/node` + Express/`node:http` adapter) | In-line request blocking / WAF, packet capture, SIEM replacement, Python/Go/Java runtimes |

### Explicit Coverage Boundaries

Klyvex Shield reports **bounded, deterministic observations**, never universal proof that an application is secure or vulnerable:

- Static scans cannot observe upstream TLS termination, WAFs, CDNs, reverse-proxy cookie rewrites, or runtime environment overrides.
- Offline dependency scanning depends on the freshness and completeness of the local verified snapshot (`intelligence/advisories/index.json`).
- Zero findings from registered scanners never guarantees the absence of vulnerabilities.

---

## Documentation & Governance

- **[AI Agent Guide (`AGENTS.md`)](AGENTS.md)** — non-interactive install/run commands, JSON output contracts, mandatory secret redaction, and automated GitHub issue reporting.
- **[Vulnerability & Secure Coding Do's and Don'ts](docs/VULNERABILITY_DOS_AND_DONTS.md)** ([PDF](docs/Klyvex-Security-Vulnerability-Dos-and-Donts.pdf)) — deterministic rule boundaries, safe knowledge distillation workflow, and concrete Do's/Don'ts across all 20 v0.1 rules.
- **[Hybrid Protection Architecture](docs/HYBRID_PROTECTION_ARCHITECTURE.md)** — open-core vs. private server boundaries, Kerckhoffs's principle, MPL-2.0 source obligations, and client integrity hardening.
- **[v0.1 Release Readiness Review](docs/V0_1_RELEASE_READINESS.md)** — package sizes, benchmarks, dependency audit, SPDX audit, and honest v0.1 readiness status.
- **[Detection Validation & False-Positive Report](docs/VALIDATION_AND_FP_REPORT.md)** — 20-rule synthetic validation metrics, threshold tuning, canary redaction audit, and graduation decisions.
- **[PHP & Node.js Runtime Parity Report](docs/PHP_NODE_PARITY_REPORT.md)** — verified 10-scenario equivalence matrix and platform-idiomatic differences.
- **[Dependency Advisory Strategy](docs/DEPENDENCY_ADVISORY_STRATEGY.md)** — OSV/GHSA source selection, CC-BY-4.0 boundary, SHA-256 verification, and fail-safe degradation.
- **[Incremental Watch Mode](docs/CODEGUARD_WATCH_MODE.md)** — `klyvex dev` architecture, memory caps, and benchmark verification.
- **[Language & Framework Rules](docs/CODEGUARD_LANGUAGE_RULES.md)** — experimental opt-in rule catalog and adapter boundaries.
- **[Passive Back to Sender Analysis](docs/BACK_TO_SENDER_ANALYSIS.md)** — evidence preservation, clustering, case reports, and offline replay gates.
- **[Release Process](docs/RELEASE_PROCESS.md)** — signed Git tags, SHA-256 checksum manifests, OIDC publishing, and intelligence updates.
- **[Engineering Roadmap](docs/ROADMAP.md)** — completed v0.1 phases and deferred post-v0.1 roadmap.
- **[Contributing Guide](CONTRIBUTING.md)** — local setup, testing, rule admission criteria, and SPDX policy.
- **[Security Policy](SECURITY.md)** — coordinated vulnerability disclosure, supported versions, and safe harbor.

## License

Core Klyvex Shield source code is licensed under the **Mozilla Public License 2.0 (MPL-2.0)**. See [`LICENSE`](LICENSE).

Offline dependency advisory data under `intelligence/advisories/` is distributed separately under **CC-BY-4.0** with upstream attribution to OSV and GitHub Advisory Database (see [`intelligence/README.md`](intelligence/README.md)).
