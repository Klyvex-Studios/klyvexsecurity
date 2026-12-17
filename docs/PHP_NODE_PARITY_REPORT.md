# Klyvex Shield Runtime — PHP & Node.js Parity Report

This document records the verified semantic parity between the **PHP Shield Runtime** (`runtime/php`) and the **Node.js Shield Runtime** (`runtime/node`, `@klyvex/shield-runtime-node`), aligned with the shared Draft 2020-12 JSON schemas in `specification/`.

## 1. Runtime Equivalence Matrix

| Capability | PHP Runtime (`runtime/php`) | Node.js Runtime (`runtime/node`) | Verified Parity |
|---|---|---|---|
| **External dependencies** | Zero (`php >= 8.1`) | Zero (`node >= 20.0.0`, built-in `node:crypto`/`node:fs`/`node:path`) | Exact |
| **Event types & normalization** | All 12 `event.schema.json` types, convenience methods, strict RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`), scalar-only `features` | All 12 `event.schema.json` types, identical convenience methods, strict RFC 3339 UTC, scalar-only `features` | 100% identical |
| **HMAC-SHA256 pseudonymization** | Domain-separated (`source:`, `account:`, `session:`) keyed HMAC-SHA256 -> `src_<24hex>`, `acct_<24hex>`, `sess_<24hex>`; fail-closed `< 16` bytes | Identical `node:crypto` HMAC-SHA256 over UTF-8 `<domain>:<trimmed>`; byte-for-byte identical pseudonymous keys for any shared `hmac_key` | 100% identical |
| **Privacy redaction** | Strips prohibited exact keys & substrings, secret-like string values (PEM, Bearer/Basic/Digest, JWT, known API prefixes, inline `k=v`), query/fragment route stripping, `redacted_fields_count` | Identical key/value redaction rules, route normalization, nested metadata depth/key caps, and `redacted_fields_count` | 100% identical |
| **Default runtime rules** | `KLY-RT-001`..`KLY-RT-005` (`rules/default_rules.json`), fail-closed `RuleLoader` & bounded `applyTuning` | `KLY-RT-001`..`KLY-RT-005` (`rules/default_rules.json`), fail-closed `RuleLoader` & bounded `applyTuning` | 100% semantic parity |
| **Sliding-window correlation & LRU bounds** | `CorrelationEngine` with `max_keys_per_rule`, `max_events_per_bucket`, `max_tracked_sessions`, expired-first + LRU eviction | `CorrelationEngine` backed by insertion-ordered JS `Map` with identical expired-first + LRU eviction and `getStats()` | 100% identical |
| **Deterministic risk scoring** | `RiskScorer` (`risk.schema.json`), no rule double-counting, ASCII-sorted `contributions`, bands (`0`, `<15`, `<35`, `<60`, `>=60`) | Identical `RiskScorer` weights, deduplication, sorting, rounding, and band thresholds | 100% identical |
| **Incident lifecycle** | `IncidentManager` (`incident.schema.json`), coalescing by `(classification, correlation_key_type, correlation_key_value)`, status transitions (`open`/`investigating`/`resolved`/`closed`), bounded timeline & evidence refs | Identical `IncidentManager` grouping, coalescing, confidence ranking, status transition audit entries, and bounds | 100% identical |
| **Local storage adapters** | `InMemoryStorageAdapter` & atomic `JsonFileStorageAdapter` (exclusive temp file + rename, fail-closed on `..`, non-`.json`, symlinks, corrupt JSON) | `InMemoryStorageAdapter` & atomic `JsonFileStorageAdapter` (`wx` + `fsync` + `rename`, identical fail-closed path & JSON envelope validation) | 100% identical |

## 2. Shared Synthetic Parity Scenarios

Executed identically against **both** `runtime/php` (via `php` + `runtime/php/autoload.php`) and `runtime/node` (via `node runtime/node/tests/emit_parity.cjs --run-scenarios`) with identical `hmac_key`, `application_id`, rule definitions, and deterministic `event_id` / `occurred_at` timestamps in `tests/test_node_php_parity.py`:

| # | Scenario | Verified Assertions (PHP == Node) |
|---|---|---|
| 1 | `all_12_event_types_and_hmac_keys` | All 12 event types normalize to identical `source_key`, `account_key`, `session_key`, `route`, `method`, `status_class`, `outcome`, `features`, and `metadata`. |
| 2 | `privacy_redaction_and_secret_stripping` | Prohibited top-level keys, feature keys, secret-like values (PEM, Bearer JWT, `sk_live_`, cookie), nested objects, query tokens, and nested metadata produce identical sanitized events, identical `redacted_fields_count`, and zero raw secret/PII leakage. |
| 3 | `kly_rt_001_brute_force_coalescing_and_lifecycle` | 4 failures below threshold (`score: 0`, `informational`, no incident); 5th creates `KLY-RT-001` incident (`score: 35`, `high`, `likely`); 6th coalesces into the same open incident without double-counting (`score: 35`, 6 `evidence_refs`, 2 timeline entries); transitions `open` -> `investigating` -> `closed`; 7th failure opens a fresh incident. |
| 4 | `kly_rt_002_authorization_denials` | 5 `authorization.denied` events trigger `KLY-RT-002` (`score: 25`, `medium`, `likely`, `authorization_abuse`). |
| 5 | `kly_rt_003_admin_auth_burst` | 3 `admin.auth_failure` events trigger `KLY-RT-003` (`score: 60`, `critical`, `likely`, `admin_authentication_abuse`). |
| 6 | `kly_rt_004_malformed_request_burst` | 10 `request.malformed` events trigger `KLY-RT-004` (`score: 20`, `medium`, `possible`, `malformed_request_abuse`). |
| 7 | `kly_rt_005_session_lifecycle_matrix` | Properly rotated session emits no incident; pre-existing unrotated session reused on `admin.action` triggers `missing_session_rotation`; explicit `features.session_rotated: false` triggers `missing_session_rotation`; 3 rapid `session.invalidated` events trigger `rapid_invalidation` (`score: 35`, `high`, `possible`). |
| 8 | `sliding_window_expiry` | Tuned 60s window for `KLY-RT-001` expires 4 prior failures before a 5th event at `t0 + 120s` -> `score: 0`, no incident. |
| 9 | `bounded_lru_eviction_stats` | Tight caps (`max_keys_per_rule: 5`, `max_events_per_bucket: 4`, `max_tracked_sessions: 5`) under 25-source spray + 12-event bucket burst + 15 sessions produce identical `getCorrelationStats()` outputs across both runtimes. |
| 10 | `tuned_risk_and_band_boundaries` | Custom `rule_tuning` (`KLY-RT-004` threshold `2`, `risk_contribution: 12`) triggers identical `low` risk band (`score: 12`) and contribution records. |

Additionally, `test_emit_samples_php_node_parity` compares `php runtime/php/tests/run_tests.php --emit-samples` directly against `node runtime/node/tests/emit_parity.cjs --emit-samples`, and validates all Node-emitted artifacts against `specification/event.schema.json`, `specification/risk.schema.json`, `specification/incident.schema.json`, and `specification/rule.schema.json`.

## 3. Intentional Platform Differences

These differences are strictly platform-idiomatic and do not alter event, rule, risk, or incident schema semantics:

1. **Rule metadata (`languages` & `KLY-RT-005` remediation):**
   - `runtime/php/rules/default_rules.json` declares `"languages": ["php"]` and references `session_regenerate_id(true)` in `KLY-RT-005.remediation`.
   - `runtime/node/rules/default_rules.json` declares `"languages": ["javascript", "typescript"]` and references `req.session.regenerate()` in `KLY-RT-005.remediation`.
   - All detection semantics (`id`, `version`, `severity`, `default_confidence`, `conditions`, `risk_contribution`, `enabled_by_default`) are identical.
2. **Default `application_id`:**
   - PHP defaults to `'klyvex_php_app'`; Node.js defaults to `'klyvex_node_app'` when `application_id` is omitted.
3. **Node-idiomatic API ergonomics:**
   - `ShieldRuntime` accepts canonical snake_case configuration keys matching PHP (`application_id`, `hmac_key`, `rules_path`, `rule_tuning`, `max_keys_per_rule`, etc.) and also accepts camelCase aliases (`applicationId`, `hmacKey`, `rulesPath`, `ruleTuning`, etc.).
   - Error classes follow JS `Error` naming (`ShieldError`, `InvalidEventError`, `InvalidRuleError`, `StorageError`) with PHP-compatible aliases (`ShieldException`, `InvalidEventException`, `InvalidRuleException`, `StorageException`).
   - `PrivacyRedactor` accepts both UTF-8 `string` and `Buffer` keys (both validated for `>= 16` bytes) and additionally blocks prototype-pollution keys (`__proto__`, `constructor`, `prototype`).
   - `runtime/node` includes a zero-dependency `createExpressAdapter(runtime, options)` helper for Express / `node:http` middleware instrumentation.
4. **Random IDs:**
   - `event_id` (`evt_<24hex>`) and `incident_id` (`inc_<20hex>`) are generated via CSPRNG (`random_bytes` in PHP, `crypto.randomBytes` in Node.js) when not supplied explicitly; format and coalescing identity invariants match identically.

## 4. Verification Commands

```powershell
# Syntax-check every Node.js file
Get-ChildItem -Recurse runtime/node -Include *.js,*.cjs,*.mjs | ForEach-Object { node --check $_.FullName }

# Pure Node.js unit suite (15 tests, zero external dependencies)
Push-Location runtime/node; npm test; Pop-Location

# Cross-language PHP <-> Node.js parity & JSON Schema validation suite
python -B -m unittest tests/test_node_php_parity.py -v
```

## 5. Coverage Boundaries

- Both runtimes perform passive, deterministic application-layer observability only; neither inspects raw network packets, reverse-proxy logs, or upstream WAF state, and neither takes offensive or retaliatory actions.
- `JsonFileStorageAdapter` is intended for local-first single-process or low-concurrency storage; multi-process horizontal deployments should use a shared storage adapter implementation conforming to the same contract.
