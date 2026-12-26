# Klyvex Shield v0.1 — Detection Validation, False-Positive Review & Benchmark Report

**Historical benchmark.** This report documents the earlier 20-rule corpus and snapshot. See the [current validation summary](VALIDATION_CURRENT.md) for all 27 rules. The earlier benchmark and tuning notes below are retained for comparison.

Validation Runner: `python -B scripts/run_validation_suite.py --format json`  
Validation Corpus: `tests/fixtures/validation/`, `tests/fixtures/safe/language_rules/`, `tests/fixtures/vulnerable/language_rules/`

## 1. Executive Summary & Test Environment

To validate Klyvex Shield's initial v0.1 detections before promoting rules to default-on status, we executed the deterministic validation and benchmark runner (`scripts/run_validation_suite.py`) across all **20 implemented rules** (**15 CodeGuard static rules** and **5 PHP Shield Runtime rules**), evaluating **133 labeled synthetic cases** (`58` vulnerable / trigger cases and `75` safe / control cases), **5 runtime threshold-tuning comparisons**, **2 static repository performance profiles**, **1 runtime event-throughput benchmark (2,000 events)**, and **12 synthetic secret/PII leakage canaries**.

| Metric | Measured Result |
|---|---|
| Rules evaluated | 20 (15 CodeGuard static + 5 PHP Shield Runtime) |
| Labeled synthetic cases evaluated | 133 (`TP=58`, `FP=0`, `TN=75`, `FN=0`) |
| Synthetic corpus precision / recall | `1.0000` / `1.0000` |
| Runtime threshold tuning checks (`KLY-RT-001`..`005`) | 5 / 5 verified (`0.1.0` -> `0.1.1-tuned`) |
| Secret & PII canary leakage check | **PASS** (`12` canaries checked, `0` leaks detected) |
| PHP Shield Runtime throughput (2,000 events) | `10,055.26 events/sec` (`0.09945 ms/event`, `198.901 ms` total) |
| CodeGuard combined scan (100-file synthetic Git repo) | `2,574.77 ms` (`38.84 files/sec`, bounded by Windows Git subprocesses) |

### Measurement Environment Disclosure

- **OS / Platform:** Windows 11 (`Windows-11-10.0.26100-SP0`), 4 logical CPUs
- **Python:** `3.12.10`
- **PHP CLI:** `8.2.12` (CLI, ZTS x64)
- **Advisory Bundle Evaluation Clock:** Fixed UTC `2026-12-17T12:00:00Z` (fresh) and `2027-01-15T00:00:00Z` (stale TTL test) against `intelligence/advisories/index.json` (`intelligence_version: 2026.12.16.1`, `ttl_seconds: 604800`).
- **Important caveat:** Precision and recall of `1.0` reflect performance on the **authorized synthetic validation corpus**, not a universal guarantee on arbitrary production codebases. Real-world repositories exhibit custom wrappers, non-standard frameworks, and upstream infrastructure controls that justify holding heuristic rules in `experimental_hold` (Section 7).

---

## 2. Per-Rule Validation Metrics & Graduation Summary

| Rule ID | Version | Surface | Category | TP | FP | TN | FN | Precision | Recall | F1 | Default Now | Graduation Decision |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|---|
| `KLY-GIT-001` | `0.1.0` | `codeguard` | `git-metadata` | 10 | 0 | 10 | 0 | 1.0 | 1.0 | 1.0 | Yes | `default_on_ready` |
| `KLY-GIT-002` | `0.1.0` | `codeguard` | `git-ignore-policy` | 4 | 0 | 2 | 0 | 1.0 | 1.0 | 1.0 | Yes | `default_on_ready` |
| `KLY-GIT-003` | `0.1.0-experimental` | `codeguard` | `git-secret-assignments` | 3 | 0 | 4 | 0 | 1.0 | 1.0 | 1.0 | No | `experimental_hold` |
| `KLY-DEP-001` | `0.1.0` | `codeguard` | `dependency-vulnerability` | 9 | 0 | 8 | 0 | 1.0 | 1.0 | 1.0 | No | `default_on_ready` |
| `KLY-DEP-002` | `0.1.0` | `codeguard` | `advisory-intelligence-status` | 4 | 0 | 3 | 0 | 1.0 | 1.0 | 1.0 | No | `default_on_ready` |
| `KLY-DEP-003` | `0.1.0` | `codeguard` | `unsupported-dependency-ecosystem` | 2 | 0 | 3 | 0 | 1.0 | 1.0 | 1.0 | No | `default_on_ready` |
| `KLY-SESSION-001` | `0.1.0` | `codeguard` | `session-security` | 3 | 0 | 6 | 0 | 1.0 | 1.0 | 1.0 | No | `default_on_ready` |
| `KLY-SESSION-002` | `0.1.0` | `codeguard` | `session-security` | 2 | 0 | 4 | 0 | 1.0 | 1.0 | 1.0 | No | `experimental_hold` |
| `KLY-FILE-001` | `0.1.0` | `codeguard` | `file-handling` | 2 | 0 | 4 | 0 | 1.0 | 1.0 | 1.0 | No | `experimental_hold` |
| `KLY-FILE-002` | `0.1.0` | `codeguard` | `file-handling` | 2 | 0 | 4 | 0 | 1.0 | 1.0 | 1.0 | No | `experimental_hold` |
| `KLY-SQL-001` | `0.1.0` | `codeguard` | `sql-injection` | 2 | 0 | 4 | 0 | 1.0 | 1.0 | 1.0 | No | `experimental_hold` |
| `KLY-XSS-001` | `0.1.0` | `codeguard` | `xss` | 2 | 0 | 4 | 0 | 1.0 | 1.0 | 1.0 | No | `experimental_hold` |
| `KLY-CSRF-001` | `0.1.0` | `codeguard` | `csrf` | 2 | 0 | 4 | 0 | 1.0 | 1.0 | 1.0 | No | `experimental_hold` |
| `KLY-RATE-001` | `0.1.0` | `codeguard` | `rate-limiting` | 2 | 0 | 4 | 0 | 1.0 | 1.0 | 1.0 | No | `experimental_hold` |
| `KLY-CODE-001` | `0.1.0` | `codeguard` | `dynamic-execution` | 3 | 0 | 4 | 0 | 1.0 | 1.0 | 1.0 | No | `experimental_hold` |
| `KLY-RT-001` | `0.1.0` | `runtime-php` | `auth.brute_force` | 1 | 0 | 2 | 0 | 1.0 | 1.0 | 1.0 | Yes | `default_on_ready` |
| `KLY-RT-002` | `0.1.0` | `runtime-php` | `authorization.abuse` | 1 | 0 | 1 | 0 | 1.0 | 1.0 | 1.0 | Yes | `default_on_ready` |
| `KLY-RT-003` | `0.1.0` | `runtime-php` | `admin.auth_abuse` | 1 | 0 | 1 | 0 | 1.0 | 1.0 | 1.0 | Yes | `default_on_ready` |
| `KLY-RT-004` | `0.1.0` | `runtime-php` | `request.malformed_burst` | 1 | 0 | 1 | 0 | 1.0 | 1.0 | 1.0 | Yes | `default_on_ready` |
| `KLY-RT-005` | `0.1.0` | `runtime-php` | `session.anomaly` | 2 | 0 | 2 | 0 | 1.0 | 1.0 | 1.0 | Yes | `default_on_ready` |

---

## 3. Per-Rule False-Positive (FP) & False-Negative (FN) Review Notes

### 3.1 Git & Secret Metadata Rules (`KLY-GIT-001`, `KLY-GIT-002`, `KLY-GIT-003`)

- **`KLY-GIT-001` (Git-tracked sensitive artifact filenames):**
  - *FP Review:* Sample suffixes (`.example`, `.sample`, `.template`, `.dist`), explicit fixture cues (`example_backup.sql.gz`, `sample_customers_export.csv`, `fixtures/mock_backup.tar.gz`, `example.tfvars`), and solution-level `NuGet.Config` are cleanly excluded. Findings carry `confidence: "possible"` and emit only `path_sha256` + pattern label (never raw filenames or file contents).
  - *FN Review:* Because the scanner is strictly metadata-only, secrets stored inside ordinary filenames (e.g., `src/config.php`) are intentionally outside `KLY-GIT-001` scope.
- **`KLY-GIT-002` (Git ignore-policy coverage):**
  - *FP Review:* Evaluates 8 fixed synthetic `.env` probes against tracked, clean `.gitignore` files (`git check-ignore -v --no-index`). Untracked local `.gitignore` edits or machine-local `info/exclude` rules are intentionally rejected as non-portable team policy.
  - *FN Review:* Only checks representative `.env` filenames at repo root and `app/`; nested monorepo packages with custom `.gitignore` files or non-dotenv secret paths are outside v0.1 probe scope.
- **`KLY-GIT-003` (Experimental Git-index secret assignments):**
  - *FP Review:* Suppresses Python multiline strings/docstrings, JS/TS standalone block comments, static multiline JS/TS template literals, dotenv templates, and common placeholder prefixes (`your_`, `example_`, `sample_`, etc.). However, real repositories often contain non-secret fixture keys, i18n keys named `password`, or mock tokens without placeholder prefixes that would trigger FPs if enabled globally.
  - *FN Review:* Does not match dynamic expressions, multiline assignments, environment lookups, or unstructured high-entropy keys without matching variable names.

### 3.2 Dependency Inventory & Advisory Rules (`KLY-DEP-001`, `KLY-DEP-002`, `KLY-DEP-003`)

- **`KLY-DEP-001` (Vulnerable dependencies):**
  - *FP Review:* Exact lockfile versions (`package-lock.json`, `composer.lock`, exact `requirements.txt` pins) take precedence over range-only manifests and emit `confidence: "confirmed"`. Range-only manifests downgrade to `possible` or `requires_review`. Verified all 9 advisories across `npm`, `Packagist`, and `PyPI` with 0 FPs on patched versions (`lodash@4.17.21`, `semver@7.5.2`, `express@4.19.2`, `guzzlehttp/guzzle@7.4.5`, `twig/twig@3.4.3`, `requests==2.31.0`, `jinja2==3.1.3`, `urllib3==2.0.7`).
  - *FN Review:* Coverage is bounded strictly by the offline advisory snapshot (`intelligence/advisories/index.json`). Advisories published after `generated_at` or absent from the local bundle cannot be detected until the snapshot is updated; transitive packages not present in parsed lockfiles or `pyproject.toml`/`requirements.txt` are not inferred.
- **`KLY-DEP-002` (Advisory intelligence & parse status):**
  - *FP Review:* Zero FPs when the bundle is valid, hash-verified, and within TTL. Reliably triggers fail-safe `requires_review` notices on stale TTL, SHA-256 hash mismatch, missing bundle, and malformed JSON manifests.
  - *FN Review:* Relies on local system clock accuracy (with a 300s future-skew guard) to detect TTL expiration.
- **`KLY-DEP-003` (Unsupported ecosystems):**
  - *FP Review:* Fires informational `requires_review` notices strictly on recognized unsupported manifests (`go.mod`, `Cargo.toml`, `Gemfile`, `pom.xml`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, etc.) so teams never mistake zero findings for clean coverage.

### 3.3 Language- & Framework-Aware Rules (`KLY-SESSION-001` .. `KLY-CODE-001`)

- **`KLY-SESSION-001` (Insecure session cookie/config):**
  - *FP Review:* Dev-only file paths (`config/dev_session.php`) and dev-environment guards (`APP_ENV === 'local'`, `NODE_ENV === 'production'` conditionals) suppressed cleanly in regression fixtures. Explicit production `secure => false` / `httpOnly: false` / `same_site => null` flags have very low structural ambiguity.
  - *FN Review:* Cannot observe runtime environment variable overrides or TLS-terminating reverse proxy cookie rewrites (`proxy_cookie_flags`).
- **`KLY-SESSION-002` (Weak session lifecycle handling):**
  - *FP Review:* Single-file login/logout handler analysis cannot see session regeneration or destruction performed inside cross-file authentication services or middleware wrappers, creating FP risk in layered production apps.
  - *FN Review:* Custom authentication flows that do not use recognized framework/PHP/Express session calls are missed.
- **`KLY-FILE-001` (Unsafe file-upload handling):**
  - *FP Review:* Upload handlers that delegate MIME/size validation or virus scanning to an external service or separate middleware file can trigger FPs when evaluated single-file.
  - *FN Review:* Non-standard upload parsers or cloud presigned-URL upload flows are outside static scope.
- **`KLY-FILE-002` (Path traversal / user-controlled filesystem paths):**
  - *FP Review:* Canonicalization + containment checks (`realpath` + `str_starts_with`, `path.resolve` + `startsWith`, `basename`) are recognized in our safe regression fixtures. Custom path-validation helper functions across files may still trigger FPs.
  - *FN Review:* Bounded single-file short-path variable tracking does not perform interprocedural taint analysis; multi-hop flows across helper modules will be missed.
- **`KLY-SQL-001` (Dynamic SQL without parameterization):**
  - *FP Review:* Parameterized PDO/MySQLi/Node queries and commented-out SQL snippets are cleanly excluded. Dynamic table/column allowlisting performed in a separate utility function can still produce FPs.
  - *FN Review:* Cross-file query builder string concatenation and custom ORM raw fragments are outside bounded single-file scope.
- **`KLY-XSS-001` (Unescaped HTML output):**
  - *FP Review:* `htmlspecialchars`, Blade `{{ }}` auto-escaping, and commented sinks produce zero FPs. Custom escaping helpers or JSON/plain-text `Content-Type` headers set in separate middleware can cause FPs on `res.send(...)`.
  - *FN Review:* Stored XSS from database reads, client-side DOM XSS, and multi-file template helpers are outside v0.1 scope.
- **`KLY-CSRF-001` (Missing/weak CSRF protection):**
  - *FP Review:* Strictly gated on explicit Laravel/Express detection; generic PHP/Node projects report `KLY-CSRF-001` as unsupported (`0` FPs). **Cross-rule finding observed during validation:** minimal Express fixtures focused solely on session lifecycle (`tests/fixtures/safe/language_rules/kly_session_002_express`) trigger `KLY-CSRF-001` and `KLY-RATE-001` when all rules run simultaneously because those minimal fixtures omit CSRF and rate-limit middleware—an expected behavior that mirrors API-gateway-protected microservices and reinforces keeping these rules opt-in until teams configure route/API exclusions.
  - *FN Review:* Non-Laravel PHP frameworks (Symfony, Slim) and non-Express Node frameworks (Fastify, NestJS, Koa) are intentionally unsupported.
- **`KLY-RATE-001` (Missing application-level rate limiting on sensitive routes):**
  - *FP Review:* Confidence is enforced by code (`language_rules.py:599`) to **never** emit `confirmed` (capped at `requires_review` / `likely`), and every finding explicitly notes that upstream reverse proxies, WAFs, CDNs, or API gateways may enforce throttling outside static visibility. Verified `rate_001_never_confirmed: true`.
  - *FN Review:* Non-standard route naming (e.g., `/v2/session-start`) outside `_SENSITIVE_ROUTE_RE` is not flagged.
- **`KLY-CODE-001` (Suspicious dynamic-execution constructs):**
  - *FP Review:* Requires a strengthening signal (`untrusted_input` or `decoding_obfuscation_chain`), suppressing benign `exec('date -u')` and `RegExp.prototype.exec()` calls. Legitimate build scripts, template compilers, or dynamic plugin loaders that decode and evaluate code could still cause FPs.
  - *Workstation AV note:* On Windows endpoints with real-time Defender enabled, synthetic PHP fixtures containing literal `shell_exec($_GET[...])` or `eval(base64_decode(...))` can be quarantined on disk. The validation runner handles this gracefully by verifying `KLY-CODE-001` PHP `eval`+`base64_decode` chains in memory (`code_001_in_memory_php_eval_checked: true`) alongside on-disk Node and safe PHP fixtures.

### 3.4 PHP Shield Runtime Rules (`KLY-RT-001` .. `KLY-RT-005`)

- **`KLY-RT-001`..`KLY-RT-005`:** All 5 deterministic sliding-window rules passed baseline benign traffic (`0` incidents), sliding-window expiry (`340s > 300s` -> `0` incidents), rotated session lifecycle (`0` incidents), and attack burst scenarios (`100%` expected rule IDs, risk scores, risk bands, classifications, and `rule_version: "0.1.0"`).
- Real-world runtime FPs primarily stem from deployment-specific traffic bursts (shared corporate NAT gateways, stale SPA polling after role downgrade, operator credential rotation typos, broken mobile API client rollouts, or multi-tab logout churn). Section 4 verifies how versioned threshold tuning resolves each of these cleanly.

---

## 4. Runtime Threshold Tuning & Rule-Version Tracking

Every runtime rule supports fail-closed threshold and window tuning via `RuleLoader::applyTuning()` or versioned rule bundles, with the exact active `rule_version` recorded inside every emitted incident's `metadata.rule_versions` and `risk.contributions[].rule_version`.

All 5 runtime rules were validated against both a **noisy benign burst** (designed to trigger baseline FPs) and a **sustained attack burst** (which must remain detected after tuning):

| Rule ID | Baseline Config (`v0.1.0`) | Tuned Config (`v0.1.1-tuned`) | Benign Burst (Events) | Attack Burst (Events) | Baseline Incidents (Benign -> Attack) | Tuned Incidents (Benign -> Attack) | Recorded Tuned `rule_version` | Status |
|---|---|---|---:|---:|---|---|---|---|
| `KLY-RT-001` | `thresh=5`, `win=300s` | `thresh=10`, `win=300s` | 6 login failures (shared NAT) | 12 login failures | `1 -> 1` | `0 -> 1` | `0.1.1-tuned` | **PASS** |
| `KLY-RT-002` | `thresh=5`, `win=300s` | `thresh=10`, `win=180s` | 6 authz denials (stale SPA) | 12 authz denials | `1 -> 1` | `0 -> 1` | `0.1.1-tuned` | **PASS** |
| `KLY-RT-003` | `thresh=3`, `win=300s` | `thresh=4`, `win=300s` | 3 admin failures (rotation typo) | 6 admin failures | `1 -> 1` | `0 -> 1` | `0.1.1-tuned` | **PASS** |
| `KLY-RT-004` | `thresh=10`, `win=120s` | `thresh=25`, `win=120s` | 12 malformed reqs (client bug) | 30 malformed reqs | `1 -> 1` | `0 -> 1` | `0.1.1-tuned` | **PASS** |
| `KLY-RT-005` | `thresh=3`, `win=300s` | `thresh=5`, `win=180s` | 3 invalidations (multi-tab) | 6 invalidations | `1 -> 1` | `0 -> 1` | `0.1.1-tuned` | **PASS** |

---

## 5. Performance Benchmarks

### 5.1 CodeGuard Static Scanners (Synthetic Git Repositories)

Benchmarks were measured using `time.perf_counter()` across freshly synthesized PHP/JS/Blade/dependency Git repositories on Windows 11 (4 CPUs):

| Profile | Files | Scanner | Elapsed (ms) | Throughput (files/s) | Latency (ms/file) | Findings |
|---|---:|---|---:|---:|---:|---:|
| `small_repo` | 20 | `dependency-inventory` | `27.565` | `725.56` | `1.3783` | 0 |
| `small_repo` | 20 | `language-rules` | `30.319` | `659.65` | `1.5160` | 0 |
| `small_repo` | 20 | `git-path-metadata` | `217.667` | `91.88` | `10.8834` | 0 |
| `small_repo` | 20 | `git-ignore-coverage` | `2,874.605` | `6.96` | `143.7302` | 0 |
| `small_repo` | 20 | **Combined (all 4 scanners)** | **`4,129.191`** | **`4.84`** | **`206.4595`** | 0 |
| `medium_repo` | 100 | `dependency-inventory` | `20.855` | `4,795.06` | `0.2085` | 0 |
| `medium_repo` | 100 | `language-rules` | `1,301.681` | `76.82` | `13.0168` | 0 |
| `medium_repo` | 100 | `git-path-metadata` | `448.229` | `223.10` | `4.4823` | 0 |
| `medium_repo` | 100 | `git-ignore-coverage` | `2,847.686` | `35.12` | `28.4769` | 0 |
| `medium_repo` | 100 | **Combined (all 4 scanners)** | **`2,574.770`** | **`38.84`** | **`25.7477`** | 0 |

**Engineering Analysis:**
- Pure-Python scanning (`dependency-inventory` at ~21 ms, `language-rules` at ~30 ms on 20 files / ~1.3 s on 100 files) scales predictably and stays well within developer CLI budgets.
- On Windows, `git-ignore-coverage` exhibits a constant ~2.85 s floor independent of repository size because it invokes 12 sequential `git` subprocesses (`8x check-ignore`, `2x ls-files`, `2x diff`), and Windows process creation + Defender scanning incurs ~230 ms per `git.exe` spawn. Linux CI (`fork`/`exec`) runs this in tens of milliseconds; batching probes via `git check-ignore -v --no-index --stdin` is recommended as a v0.2 Windows latency optimization.

### 5.2 PHP Shield Runtime Event Throughput & Memory Bounds

Measured via PHP `hrtime(true)` over **2,000 mixed runtime events** (normal requests, auth failures, authorization denials, malformed requests, and session lifecycle events) with strict correlation caps (`max_keys_per_rule=500`, `max_events_per_bucket=50`, `max_tracked_sessions=500`):

| Metric | Measured Result |
|---|---|
| Events processed | `2,000` |
| Total wall-clock time | `198.901 ms` |
| Sustained throughput | `10,055.26 events/sec` |
| Mean latency per event | `0.09945 ms/event` |
| Incidents created | `15` |
| Tracked keys at completion (`KLY-RT-001/002/004`) | `25` total (`10` / `10` / `5`, cap `500`/rule) |
| Tracked events in sliding windows | `925` total (cap `50`/bucket) |
| Tracked sessions at completion | `10` (cap `500`) |

Runtime overhead is under **0.10 ms per event**, well below typical PHP web-request latency budgets (20–100 ms), with bounded memory eviction verified active.

---

## 6. Secret & Privacy Redaction Audit

Twelve synthetic canaries spanning raw passwords, API keys (`sk_live_...`), Bearer tokens, URL query tokens, raw IPv4 addresses, raw email addresses, raw session tokens, and hardcoded code/env secrets were injected into ephemeral Git, language-rule, and PHP runtime inputs:

- **Canaries checked:** `12` (`5` static CodeGuard canaries + `7` PHP Shield Runtime canaries)
- **Raw leaks in findings, events, incidents, or validation report:** **`0`**
- **Audit result:** **PASS**

---

## 7. Explicit Graduation Recommendations (Default-On vs Experimental)

Per the rule-admission gate in `docs/RULE_SPECIFICATION.md` and `docs/rules/V0_1_RULE_PACK.md`:

### 7.1 `default_on_ready` (11 Rules)

Recommended for default-on operation in v0.1:

1. **`KLY-GIT-001`** *(already default-on)* — Deterministic metadata-only Git artifact classification; emits hashed paths only.
2. **`KLY-GIT-002`** *(already default-on)* — Deterministic fixed-probe `.gitignore` team policy check.
3. **`KLY-DEP-001`** — Deterministic offline lockfile/manifest advisory matching with clear `confirmed`/`possible`/`requires_review` confidence tiers.
4. **`KLY-DEP-002`** — Mandatory fail-safe companion to `KLY-DEP-001` reporting stale/corrupted/missing intelligence or parse failures.
5. **`KLY-DEP-003`** — Mandatory coverage-boundary disclosure for unsupported ecosystems.
6. **`KLY-SESSION-001`** — Explicit static production cookie security flags (`Secure`, `HttpOnly`, `SameSite`) with dev-path and dev-environment exclusions.
7. **`KLY-RT-001` .. `KLY-RT-005`** *(already default-on in PHP Shield Runtime)* — Deterministic bounded sliding-window correlation with HMAC-SHA256 pseudonymization and versioned threshold tuning.

### 7.2 `experimental_hold` (9 Rules — Remain Opt-In / Default-Off)

Must remain opt-in (`enabled_by_default: false`) until validated on a broader real-world open-source PHP/Laravel/Node/Express repository corpus:

1. **`KLY-GIT-003`** — Byte-level assignment regex without provider token grammar or entropy/context modeling.
2. **`KLY-SESSION-002`** — Single-file login/logout inspection cannot observe cross-file auth abstractions.
3. **`KLY-FILE-001`** — Single-file upload inspection cannot observe external validation middleware or object-storage execution policies.
4. **`KLY-FILE-002`** — Bounded short-path variable tracking without whole-program AST/CFG taint analysis.
5. **`KLY-SQL-001`** — Bounded regex SQL interpolation tracking without cross-module ORM/query-builder modeling.
6. **`KLY-XSS-001`** — Bounded output sink inspection without custom helper or middleware `Content-Type` awareness.
7. **`KLY-CSRF-001`** — Explicit Laravel/Express adapters only; bespoke stateless API middleware can trigger FPs without explicit exclusions.
8. **`KLY-RATE-001`** — Cannot statically observe upstream WAFs, CDNs, reverse proxies, or API gateways; confidence permanently capped below `confirmed`.
9. **`KLY-CODE-001`** — Legitimate build scripts, compilers, and dynamic plugin loaders require broader real-repo FP calibration.

---

## 8. Documented v0.1 Coverage Boundaries

Klyvex Shield findings are **bounded observations**, never universal proof that an application is secure or vulnerable:

- **No whole-program taint analysis:** Static language rules perform bounded, single-file analysis (capped at `256 KiB` per file and `5,000` files per scan) and do not perform interprocedural AST/CFG taint tracking or dynamic execution.
- **Explicit framework adapters only:** `KLY-CSRF-001` and `KLY-RATE-001` apply strictly when Laravel or Express evidence is explicitly detected; generic PHP/Node projects and other frameworks (Symfony, Fastify, NestJS, Django, Rails) are reported as unsupported rather than guessed vulnerable.
- **Offline advisory dependency:** Dependency scanning (`KLY-DEP-001`) makes zero network calls and depends entirely on the freshness and completeness of the local verified advisory snapshot (`intelligence/advisories/index.json`). Supported ecosystems in v0.1 are strictly `npm`, `Packagist`, and `PyPI`.
- **External infrastructure controls invisible to static scans:** Upstream TLS termination, reverse-proxy cookie rewriting, WAF/CDN rate limiting, and cloud bucket execution policies cannot be observed statically.
- **Passive, defensive runtime only:** PHP Shield Runtime correlates normalized telemetry strictly within bounded in-memory sliding windows and never performs blocking, offensive, or retaliatory actions.
