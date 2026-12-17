# Engineering Roadmap

This roadmap converts the feasibility study into an implementation sequence. Dates are intentionally not hard-coded; work moves forward only when the acceptance criteria of the previous stage are satisfied.

## Phase 0 — Product definition

Status: **completed (v0.1)**

Deliverables:

- Product scope (`docs/PRODUCT_SCOPE.md`).
- Initial target user & scope review (`docs/V0_1_SCOPE_REVIEW.md`).
- Threat model (`docs/THREAT_MODEL.md`).
- Privacy model (`docs/PRIVACY_MODEL.md`).
- Security boundaries (`docs/SECURITY_BOUNDARIES.md`).
- Candidate initial rule pack (`docs/rules/V0_1_RULE_PACK.md`).
- Initial success metrics (`docs/SUCCESS_CRITERIA.md`).

Exit criteria:

- v0.1 non-goals are explicit.
- Initial rules have stable IDs.
- No rule is described as "detect everything."

## Phase 1 — Shared specification

Status: **completed (v0.1)**

Deliverables:

- Finding schema (`specification/finding.schema.json`).
- Event schema (`specification/event.schema.json`).
- Rule schema (`specification/rule.schema.json`).
- Risk schema (`specification/risk.schema.json`).
- Incident schema (`specification/incident.schema.json`).
- Shared test examples (`specification/examples/representative.examples.json`) & validator (`scripts/validate_schemas.py`).

Exit criteria:

- Schemas validate representative examples.
- PHP and Node implementers use them without changing their meaning.
- No schema requires secrets/raw credentials.

## Phase 2 — CodeGuard CLI MVP

Status: **completed (v0.1)**

Deliverables:

- Project-root discovery (`codeguard/core.py`).
- Fail-closed `.klyvex.toml` configuration loading.
- Scanner registry and Finding contract validation.
- Finding aggregation and deterministic sorting.
- Human-readable terminal output and deterministic JSON output (`codeguard/cli.py`).
- `scan`, `staged`, `ci`, and `dev` commands with deterministic exit codes.

Exit criteria:

- Empty/safe sample projects scan successfully.
- Exit codes are deterministic.
- Invalid configuration fails safely.

## Phase 3 — High-confidence scanners

Status: **completed (v0.1)**

Implemented scanners:

1. Git tracked/staged sensitive artifact filenames (`KLY-GIT-001`, metadata-only with hashed paths).
2. Git ignore-policy coverage probes (`KLY-GIT-002`).
3. Experimental bounded Git-index secret assignment indicators (`KLY-GIT-003`, default-off, redacted).
4. Offline dependency inventory, OSV+GHSA advisory strategy, SHA-256 verification, and fail-safe ecosystem notices (`KLY-DEP-001`, `KLY-DEP-002`, `KLY-DEP-003`; `docs/DEPENDENCY_ADVISORY_STRATEGY.md`).

Exit criteria:

- Safe and vulnerable synthetic fixtures exist for every implemented rule.
- False positives are reviewed (`docs/VALIDATION_AND_FP_REPORT.md`).
- Secret values are not leaked into findings (canary-verified).

## Phase 4 — Initial language/framework-aware checks

Status: **completed (v0.1 — experimental / opt-in)**

Implemented in `codeguard/scanners/language_rules.py` (`docs/CODEGUARD_LANGUAGE_RULES.md`):

- Session configuration & lifecycle (`KLY-SESSION-001`, `KLY-SESSION-002`).
- File upload handling & path traversal (`KLY-FILE-001`, `KLY-FILE-002`).
- SQL injection-relevant flows (`KLY-SQL-001`).
- XSS-relevant flows (`KLY-XSS-001`).
- CSRF checks for explicitly supported Laravel & Express adapters (`KLY-CSRF-001`).
- Rate-limit evidence for explicitly supported Laravel & Express adapters (`KLY-RATE-001`, confidence capped below `confirmed`).
- Suspicious dynamic-execution constructs (`KLY-CODE-001`).

All heuristic language rules remain opt-in (`enabled_by_default = False`) until calibrated on broader real-world repositories.

## Phase 5 — Incremental watch mode

Status: **completed (v0.1)**

Deliverables (`codeguard/watch.py`, `docs/CODEGUARD_WATCH_MODE.md`):

- Cross-platform stat-based filesystem change detection (`take_snapshot`).
- Scanner dependency mapping (`ScannerDependencyMap` / `WatchTarget`).
- Atomic stale-finding updates (`FindingStore`).
- Deterministic debouncing (`ChangeDebouncer`).
- 600-file multi-ecosystem incremental benchmark (`codeguard/tests/test_watch.py`).

Exit criteria:

- A single-file change skips unrelated scanners and inspects only affected paths.
- Stale findings are removed/updated atomically.

## Phase 6 — Pre-commit and CI hardening

Status: **completed (v0.1)**

Deliverables:

- Fail-closed bounded staged-file scanning (`klyvex staged`).
- Policy-based CI exit codes (`klyvex ci`, `EXIT_POLICY = 2`, `[codeguard].fail_on`).
- Deterministic machine-readable JSON reports and terminal-safe log escaping.
- Multi-language CI quality gate (`scripts/comprehensive_quality.py`), Semgrep SAST, and Zizmor GitHub Actions security lint.

## Phase 7 — PHP Shield Runtime MVP

Status: **completed (v0.1)**

Deliverables (`runtime/php/`):

- Zero-dependency PHP `>= 8.1` event instrumentation API (`ShieldRuntime`).
- Privacy-minimizing event normalization & HMAC-SHA256 pseudonymization (`EventNormalizer`, `PrivacyRedactor`).
- Fail-closed rule loading and versioned threshold tuning (`RuleLoader`).
- Deterministic feature extraction (`FeatureExtractor`).
- Bounded sliding-window LRU correlation (`CorrelationEngine`).
- Deterministic risk scoring (`RiskScorer`) and incident lifecycle coalescing (`IncidentManager`).
- Local `InMemoryStorageAdapter` and atomic fail-closed `JsonFileStorageAdapter`.

Implemented event families: authentication, authorization, request metadata, session lifecycle, and administrative security events (`KLY-RT-001`..`KLY-RT-005`).

## Phase 8 — Detection validation

Status: **completed (v0.1 synthetic validation; field validation remains an operational release gate)**

Deliverables (`scripts/run_validation_suite.py`, `docs/VALIDATION_AND_FP_REPORT.md`):

- 133 labeled synthetic cases across all 20 implemented rules (`TP=58, FP=0, TN=75, FN=0`).
- Runtime threshold-tuning verification across `KLY-RT-001`..`KLY-RT-005` (`0.1.0` -> `0.1.1-tuned`).
- 12-canary secret/PII leakage audit (`0` leaks).
- Static scan and PHP runtime throughput benchmarks (`10,055.26 events/sec`, `0.09945 ms/event`).
- Explicit default-on (`11` rules) vs. experimental-hold (`9` rules) graduation decisions.

## Phase 9 — Passive Back to Sender

Status: **completed (v0.1)**

Deliverables (`codeguard/back_to_sender.py`, `docs/BACK_TO_SENDER_ANALYSIS.md`):

- Tamper-evident evidence preservation with deep redaction (`evidence_sha256`, `bundle_sha256`).
- Chronological timeline reconstruction with operational phase labels.
- Pseudonymous activity grouping (`pseudonymous_behavioral_grouping`, non-attribution disclaimer).
- Confirmed vs. heuristic behavioral indicators.
- Sanitized JSON and Markdown case reports.
- Fail-closed **offline dry-run** authorized replay planner strictly restricted to local/private/reserved staging environments (`network_execution_enabled = False`).

Zero live networking and zero automatic retaliation.

## Phase 10 — Node.js Runtime

Status: **completed (v0.1)**

Deliverables (`runtime/node/`, `docs/PHP_NODE_PARITY_REPORT.md`):

- Zero-dependency native Node.js `>= 20.0.0` implementation (`@klyvex/shield-runtime-node`) plus Express/`node:http` middleware adapter.
- 15 native `node:test` unit tests and 10 shared cross-language PHP/Node parity scenarios (`tests/test_node_php_parity.py`).
- Verified 100% semantic parity and JSON Schema Draft 2020-12 compliance.

## Phase 11 — Release hardening

Status: **completed (v0.1 technical deliverables; public release & field validation pending)**

Deliverables:

- Production `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, GitHub issue/PR templates, and Zizmor-compliant auto-label workflow.
- Release readiness audit (`docs/V0_1_RELEASE_READINESS.md`) with measured package sizes, benchmarks, compatibility matrix, dependency audit, and SPDX/licensing audit.
- Release signing, SHA-256 checksum manifest, OIDC publishing, and intelligence update runbook (`docs/RELEASE_PROCESS.md`).
- Canonical MPL-2.0 `LICENSE` and `SPDX-License-Identifier: MPL-2.0` headers across core source files (with CC-BY-4.0 advisory data separation).

## Deferred roadmap

Only after v0.1 is field-validated:

- Windows `git check-ignore --stdin` batching optimization and expanded ecosystem lockfile support (`yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, Cargo, Go).
- Klyvex Hub & hosted multi-site monitoring.
- Managed rule & intelligence distribution CLI (`klyvex update-intel`).
- Notifications/integrations.
- Optional AI incident analyst & RAG knowledge retrieval.
- ML/anomaly signals.
- IDE/editor integrations.

## Work-order rule

Do not begin a later phase simply because it is more interesting. A phase may be prototyped for research, but production implementation follows the dependency order above.
