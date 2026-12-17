# Klyvex Shield v0.1 — Release Readiness Review

Status: **v0.1 Engineering Hardening Complete (Human / Field Validation Gate Remains Open)**  
Tracker: GitHub Issue `#13`

This document audits every release-readiness criterion required before cutting and publicly distributing Klyvex Shield `v0.1.0`. All package sizes, benchmark timings, validation counts, and dependency checks below are directly measured against this repository.

---

## 1. Installation & Configuration Summary

Klyvex Shield v0.1 ships three self-contained local components with zero third-party runtime dependencies:

| Component | Package Name | Install / Load Path | Minimum Runtime | Configuration Surface |
| --- | --- | --- | --- | --- |
| **CodeGuard CLI** | `klyvex-codeguard` (`pyproject.toml`) | `python -m pip install -e .` (exposes `klyvex`) | Python `>= 3.11` (+ Git for Git modes) | Optional non-symlink `.klyvex.toml` with `[codeguard].fail_on` (`informational`/`low`/`medium`/`high`/`critical`); fails closed (`EXIT_CONFIG = 3`) on unknown keys or symlinks |
| **PHP Shield Runtime** | `klyvex/shield-runtime-php` (`runtime/php/composer.json`) | PSR-4 `Klyvex\Shield\` via Composer or `runtime/php/autoload.php` | PHP `>= 8.1` | Array config (`application_id`, `hmac_key >= 16 bytes`, `rules_path`, `rule_tuning`, correlation bounds, storage adapter) |
| **Node.js Shield Runtime** | `@klyvex/shield-runtime-node` (`runtime/node/package.json`) | CommonJS `require('@klyvex/shield-runtime-node')` + `./express` export | Node.js `>= 20.0.0` | Identical snake_case options (plus camelCase aliases) with fail-closed HMAC key & rule validation |

CLI commands (`klyvex scan`, `klyvex staged`, `klyvex ci`, `klyvex dev`) support deterministic `--format text` and `--format json` output and deterministic exit codes (`0` OK, `1` internal error, `2` CI policy failure, `3` configuration/input error).

---

## 2. Supported Language, Framework & Ecosystem Matrix

| Capability | Explicitly Supported in v0.1 | Explicitly Unsupported / Out of Scope in v0.1 |
| --- | --- | --- |
| **Git Metadata & Ignore Policy** (`KLY-GIT-001`, `KLY-GIT-002`) | Any local Git repository (Linux, macOS, Windows); tracked & staged sensitive artifact filenames and `.gitignore` coverage probes | Non-Git VCS, arbitrary untracked file content scanning, full Git commit history rewriting |
| **Offline Dependency Advisories** (`KLY-DEP-001`..`003`) | `npm` (`package-lock.json`, `package.json`), `Packagist` (`composer.lock`, `composer.json`), `PyPI` (`requirements.txt`, `pyproject.toml`) | Cargo (`Cargo.toml`/`Cargo.lock`), Go (`go.mod`/`go.sum`), Maven/Gradle (`pom.xml`/`build.gradle*`), Bundler (`Gemfile*`), NuGet (`packages.lock.json`), `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile*`, `uv.lock` — always surfaced via `KLY-DEP-003` |
| **Language & Framework Static Rules** (`KLY-SESSION-001`..`KLY-CODE-001`, opt-in) | PHP, JavaScript, TypeScript; explicit framework adapters for **Laravel** and **Express** (`KLY-CSRF-001`, `KLY-RATE-001`) | Whole-program interprocedural AST/CFG taint analysis; Symfony, Slim, Fastify, NestJS, Koa, Django, Flask, Rails (reported as unsupported rather than guessed) |
| **Shield Runtime Telemetry** (`KLY-RT-001`..`005`) | PHP `>= 8.1`, Node.js `>= 20.0.0` (including zero-dependency Express / `node:http` middleware adapter) | Inline blocking/WAF, raw packet capture, multi-host distributed correlation storage (single-process `JsonFileStorageAdapter` shipped; multi-process requires shared adapter) |
| **Back to Sender Defensive Analysis** | Normalized `event.schema.json` + `incident.schema.json` telemetry (Python `>= 3.11`) | Any live network I/O, external scanning/probing, automatic exploitation, or retaliatory ("hack-back") actions |

---

## 3. Coverage Boundaries & False-Positive Guidance

Full per-rule validation metrics, FP/FN review notes, and graduation decisions are documented in [`docs/VALIDATION_AND_FP_REPORT.md`](VALIDATION_AND_FP_REPORT.md):

- **Synthetic validation baseline:** All **20 implemented rules** (15 CodeGuard static + 5 Shield Runtime) achieved `TP=58, FP=0, TN=75, FN=0` across **133 labeled synthetic cases**, with **12/12 secret & PII canary checks passing (`0` raw leaks)**.
- **Graduation discipline (`11` default-on ready vs. `9` experimental hold):**
  - **`default_on_ready` (11 rules):** `KLY-GIT-001`, `KLY-GIT-002`, `KLY-DEP-001`, `KLY-DEP-002`, `KLY-DEP-003`, `KLY-SESSION-001`, and `KLY-RT-001`..`KLY-RT-005`.
  - **`experimental_hold` (9 rules, remain opt-in `enabled_by_default: false`):** `KLY-GIT-003`, `KLY-SESSION-002`, `KLY-FILE-001`, `KLY-FILE-002`, `KLY-SQL-001`, `KLY-XSS-001`, `KLY-CSRF-001`, `KLY-RATE-001`, and `KLY-CODE-001`.
- **False-positive tuning guidance:**
  - Static language rules are bounded to single-file inspection (`256 KiB` per file, `5,000` files max) and cannot observe cross-file middleware, upstream reverse proxies, WAFs, or CDNs. `KLY-RATE-001` is hard-capped below `confirmed` in code.
  - Runtime rules (`KLY-RT-001`..`005`) support fail-closed, versioned threshold/window tuning via `RuleLoader::applyTuning()` / `rule_tuning` (verified across all 5 rules from `0.1.0` -> `0.1.1-tuned` to suppress shared-NAT, stale-SPA, rotation-typo, buggy-client, and multi-tab benign bursts without missing sustained attack bursts).
  - Never treat `0 findings` as proof of security; always inspect `coverage_notice`, `KLY-DEP-002` (intelligence health/parse issues), and `KLY-DEP-003` (unscanned ecosystems).

---

## 4. Measured Package Sizes

Measured directly on the `feat/issue-13-release-hardening` worktree (excluding `__pycache__`, `.git`, `node_modules`, and `vendor`, after applying all MPL-2.0 SPDX headers):

| Directory | Total Files (incl. tests) | Total Size (Bytes) | Total Size (KiB) | Production / Package Files (excl. `tests/`) | Production Size (Bytes) | Production Size (KiB) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `codeguard/` | 136 | 1,353,077 | 1,321.36 KiB | 15 | 487,836 | 476.40 KiB |
| `runtime/php/` | 20 | 154,648 | 151.02 KiB | 19 | 118,706 | 115.92 KiB |
| `runtime/node/` | 18 | 141,580 | 138.26 KiB | 16 | 106,992 | 104.48 KiB |
| `intelligence/` | 5 | 17,083 | 16.68 KiB | 5 | 17,083 | 16.68 KiB |
| `specification/` | 7 | 16,230 | 15.85 KiB | 7 | 16,230 | 15.85 KiB |
| **Combined Total** | **186** | **1,682,618** | **1,643.18 KiB** | **62** | **746,847** | **729.34 KiB** |

**Footprint assessment:** All production code, shared schemas, and offline intelligence combined weigh **729.34 KiB** (< 0.75 MiB), keeping CLI and runtime installs lightweight for local laptops, containers, and air-gapped CI runners.

---

## 5. Full-Scan & Runtime-Overhead Benchmarks

Benchmarks cited from [`docs/VALIDATION_AND_FP_REPORT.md`](VALIDATION_AND_FP_REPORT.md) (Windows 11, 4 logical CPUs, Python `3.12.10`, PHP `8.2.12`) and [`docs/CODEGUARD_WATCH_MODE.md`](CODEGUARD_WATCH_MODE.md):

### 5.1 CodeGuard Static Scan Latency

| Repository Profile | Files | Scanner | Elapsed (ms) | Throughput (files/s) | Latency (ms/file) |
| --- | ---: | --- | ---: | ---: | ---: |
| `small_repo` | 20 | `dependency-inventory` | `27.565` | `725.56` | `1.3783` |
| `small_repo` | 20 | `language-rules` | `30.319` | `659.65` | `1.5160` |
| `small_repo` | 20 | `git-path-metadata` | `217.667` | `91.88` | `10.8834` |
| `small_repo` | 20 | `git-ignore-coverage` | `2,874.605` | `6.96` | `143.7302` |
| `small_repo` | 20 | **Combined (all 4 scanners)** | **`4,129.191`** | **`4.84`** | **`206.4595`** |
| `medium_repo` | 100 | `dependency-inventory` | `20.855` | `4,795.06` | `0.2085` |
| `medium_repo` | 100 | `language-rules` | `1,301.681` | `76.82` | `13.0168` |
| `medium_repo` | 100 | `git-path-metadata` | `448.229` | `223.10` | `4.4823` |
| `medium_repo` | 100 | `git-ignore-coverage` | `2,847.686` | `35.12` | `28.4769` |
| `medium_repo` | 100 | **Combined (all 4 scanners)** | **`2,574.770`** | **`38.84`** | **`25.7477`** |

*Note on Windows Git latency:* `git-ignore-coverage` invokes 12 sequential `git` subprocesses (~2.85 s floor on Windows due to process spawn + Defender overhead; tens of milliseconds on Linux CI). Batching probes via `git check-ignore --stdin` is tracked as a v0.2 optimization.

### 5.2 Incremental Watch Mode (`klyvex dev`)

Verified in `codeguard/tests/test_watch.py` (`LargeRepoBenchmarkTests`) on a synthetic **600-file multi-ecosystem repository** (+ 100 ignored `node_modules` files):
- Single `.py` file edit skips unrelated scanners (`js-scanner`, `cfg-scanner`), scans only the **1 changed file**, enforces strict caps (`MAX_TRACKED_FILES = 50,000`, `MAX_PENDING_EVENTS = 10,000`, `MAX_STORED_FINDINGS = 5,000`), and completes well below the `2.0 s` CI ceiling (typically sub-100 ms locally).

### 5.3 Shield Runtime Event Throughput & Memory Bounds

Measured via PHP `hrtime(true)` over **2,000 mixed runtime events** with correlation bounds (`max_keys_per_rule=500`, `max_events_per_bucket=50`, `max_tracked_sessions=500`):

- **Total wall-clock time:** `198.901 ms`
- **Sustained throughput:** `10,055.26 events/sec`
- **Mean latency per event:** `0.09945 ms/event` (< 0.10 ms overhead per event)
- **Memory safety:** Bounded eviction verified active (`25` tracked keys vs. `500`/rule cap; `925` window entries vs. `50`/bucket cap; `10` tracked sessions vs. `500` cap).

---

## 6. Rule & Intelligence Versioning and Independent Update Process

- **Schema Versioning (`specification/`):** Frozen at SemVer `0.1.0` across `finding.schema.json`, `event.schema.json`, `rule.schema.json`, `risk.schema.json`, and `incident.schema.json`.
- **Rule Versioning:** Every static and runtime rule carries an independent `rule_version` (SemVer, e.g., `0.1.0`, or tuned override `0.1.1-tuned`) recorded inside every Finding and Incident for reproducible audits.
- **Advisory Intelligence Versioning (`intelligence/advisories/index.json`):**
  - Uses independent CalVer `intelligence_version` (`YYYY.MM.DD.N`, currently `2026.12.16.1`) with explicit `generated_at` and `ttl_seconds` (`604800` = 7 days default).
  - Snapshots are immutable once published and distributed with companion `.sha256` digests verified via constant-time comparison (`hmac.compare_digest`), symlink rejection, `4 MiB` byte cap, and strict schema validation before any dependency matching runs.
  - Consumers can update or pin local advisory snapshots independently of CLI upgrades (see [`docs/DEPENDENCY_ADVISORY_STRATEGY.md`](DEPENDENCY_ADVISORY_STRATEGY.md) and [`docs/RELEASE_PROCESS.md`](RELEASE_PROCESS.md)).

---

## 7. Dependency Audit

### 7.1 Runtime Dependencies (Production Packages)

| Package | Manifest | Production Runtime Dependencies | Verification |
| --- | --- | --- | --- |
| `klyvex-codeguard` | `pyproject.toml` | **`[]` (0 third-party packages; Python stdlib only)** | Verified (`dependencies = []`; build backend `setuptools>=68`) |
| `klyvex/shield-runtime-php` | `runtime/php/composer.json` | **`0` third-party packages (`php >= 8.1` only)** | Verified (`require` contains only `"php": ">=8.1"`) |
| `@klyvex/shield-runtime-node` | `runtime/node/package.json` | **`{}` (0 third-party packages; Node built-ins `node:crypto`/`node:fs`/`node:path` only)** | Verified (`dependencies: {}`, zero `devDependencies`) |

### 7.2 Pinned CI & Development Toolchain Versions

All GitHub Actions workflows pin third-party actions by **full 40-character commit SHA** with `persist-credentials: false` and minimal scoped permissions, audited automatically by Zizmor:

| Tool / Action | Pinned Reference / Version | Role |
| --- | --- | --- |
| `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` (`v4`) | Read-only repository checkout |
| `actions/setup-python` | `a26af69be951a213d495a4c3e4e4022e16d87065` (`v5`) | Python 3.11 / 3.13 CI matrix |
| `actions/github-script` | `ed597411d8f924073f98dfc5c65a23a2325f34cd` (`v8`) | Trusted API automation & auto-labeling |
| `zizmorcore/zizmor-action` | `e639db99335bc9038abc0e066dfcd72e23d26fb4` (`v0.3.0`, CLI `v1.32.0`) | GitHub Actions supply-chain & expression audit |
| `semgrep` | `1.178.0` (exact pin) | Offline local SAST (`.semgrep/klyvex-security.yml`, metrics off) |
| `ruff` | `0.17.3` (exact pin) | Python syntax & security-relevant static lint (`E9,F63,F7,F82`) |
| `jsonschema` | `>=4.23,<5` | Draft 2020-12 schema validation in CI (`scripts/validate_schemas.py`) |

---

## 8. PHP / Node.js Runtime Parity Status

Verified in [`docs/PHP_NODE_PARITY_REPORT.md`](PHP_NODE_PARITY_REPORT.md) and enforced by `tests/test_node_php_parity.py`:

- **10/10 shared synthetic scenarios** produce semantically identical normalized events, byte-for-byte identical HMAC-SHA256 pseudonymous keys (`src_*`, `acct_*`, `sess_*`), identical privacy redaction counts, identical sliding-window LRU eviction stats, identical risk scores/bands, and identical incident coalescing/lifecycle transitions across PHP `>= 8.1` and Node.js `>= 20.0.0`.
- All sample outputs from both runtimes validate against `specification/{event,risk,incident,rule}.schema.json`.
- Only intentional platform-idiomatic differences exist (rule `languages`/remediation text, default `application_id`, JS camelCase option aliases, and Express middleware helper).

---

## 9. Licensing & SPDX Audit Summary

- **Canonical license:** Root [`LICENSE`](../LICENSE) contains the verbatim **Mozilla Public License Version 2.0 (MPL-2.0)**.
- **SPDX header coverage:** All **48 core source files** audited across `codeguard/*.py`, `codeguard/scanners/*.py`, `scripts/*.py`, `runtime/php/src/**/*.php` (+ `autoload.php`), and `runtime/node/src/**/*.js`, plus `.github/scripts/auto-label.cjs`, carry an explicit `SPDX-License-Identifier: MPL-2.0` header. Automated enforcement is verified in `tests/test_release_readiness.py`.
- **Advisory data separation (CC-BY-4.0):** Dependency advisory snapshots reside exclusively as separate JSON data files under `intelligence/advisories/` with explicit `license: "CC-BY-4.0"`, upstream `sources`, and attribution in [`intelligence/README.md`](../intelligence/README.md) — cleanly satisfying MPL-2.0 Section 3.3 Larger Work separation.

---

## 10. Honest v0.1 Release-Readiness Verdict

### Ready for v0.1 Technical Release Candidate

- Local-first deterministic CodeGuard CLI (`scan`, `staged`, `ci`, `dev`), Git metadata/ignore scanners, offline dependency advisory engine, passive Back to Sender analysis, and parity-verified PHP + Node.js Shield Runtimes are implemented, schema-validated, zero-dependency, and covered by automated regression suites.
- Governance, security disclosure policy (`SECURITY.md`), contributor standards (`CONTRIBUTING.md`), structured issue/PR templates, release signing process (`docs/RELEASE_PROCESS.md`), and Zizmor-compliant auto-label workflow are in place.

### Explicitly Remaining Experimental / Operational Gates

1. **Experimental / opt-in rules (`9` rules):** `KLY-GIT-003`, `KLY-SESSION-002`, `KLY-FILE-001`, `KLY-FILE-002`, `KLY-SQL-001`, `KLY-XSS-001`, `KLY-CSRF-001`, `KLY-RATE-001`, and `KLY-CODE-001` remain `enabled_by_default: false` (`experimental_hold`) until calibrated on real-world open-source PHP/Laravel and Node/Express codebases.
2. **Human & authorized field validation (separate operational gate):** All metrics above come from synthetic corpora and local benchmarks. Before flipping the repository public or publishing `v0.1.0` to PyPI/Packagist/npm, maintainers must complete independent human review, authorized alpha/field testing on real web applications, and final public-release timing sign-off.
3. **Default CLI registration of dependency scanner (`KLY-DEP-001..003`):** Validated as `default_on_ready` in `docs/VALIDATION_AND_FP_REPORT.md`; wiring it into `_default_registry_for` alongside packaged advisory bundle discovery is a deliberate release-candidate decision to confirm after field validation.
