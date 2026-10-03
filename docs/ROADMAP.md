# Engineering Roadmap

This roadmap converts the feasibility study into an implementation sequence. Dates are intentionally not hard-coded; work should move forward only when the acceptance criteria of the previous stage are satisfied.

## Phase 0 — Product definition

Status: **in progress**

Deliverables:

- Product scope.
- Initial target user.
- Threat model.
- Privacy model.
- Security boundaries.
- Candidate initial rule pack.
- Initial success metrics to be quantified.

Exit criteria:

- v0.1 non-goals are explicit.
- Initial rules have stable IDs.
- No rule is described as "detect everything."

## Phase 1 — Shared specification

Deliverables:

- Finding schema.
- Event schema.
- Rule schema.
- Risk schema.
- Incident schema.
- Shared test examples.

Exit criteria:

- Schemas validate representative examples.
- PHP and Node implementers can use them without changing their meaning.
- No schema requires secrets/raw credentials.

## Phase 2 — CodeGuard CLI MVP

Deliverables:

- Project-root discovery.
- Configuration loading.
- Scanner registry.
- Finding aggregation.
- Human-readable terminal output.
- Machine-readable output.
- `scan`, `staged`, and `ci` command skeletons.

Exit criteria:

- Empty/safe sample projects scan successfully.
- Exit codes are deterministic.
- Invalid configuration fails safely.

## Phase 3 — High-confidence scanners

Priority order:

1. Git tracked/staged sensitive files.
2. Secret/credential indicators with redaction.
3. Sensitive test/production data indicators.
4. Dangerous deployment artifacts.
5. Production-risk configuration checks.
6. Dependency inventory and advisory-source strategy.

Exit criteria:

- Safe and vulnerable fixtures exist for every enabled rule.
- False positives are reviewed.
- Secret values are not leaked into findings.

## Phase 4 — Initial language/framework-aware checks

Candidate work:

- Session configuration.
- File handling/path traversal.
- SQL injection-relevant flows.
- XSS-relevant flows.
- CSRF checks for explicitly supported frameworks.
- Rate-limit evidence for explicitly supported frameworks.
- Suspicious execution/backdoor-like patterns.

Important: these rules should be added one by one, not as a generic promise of complete SAST coverage.

## Phase 5 — Incremental watch mode

Deliverables:

- Filesystem change detection.
- Scanner dependency mapping.
- Incremental finding updates.
- Debouncing.
- Large-repository benchmarks.

Exit criteria:

- A single-file change normally avoids a full project rescan.
- Stale findings are removed/updated correctly.

## Phase 6 — Pre-commit and CI hardening

Deliverables:

- Staged-file scanning.
- Policy-based CI exit codes.
- Machine-readable reports.
- Baseline/suppression strategy.

## Phase 7 — PHP Shield Runtime MVP

Deliverables:

- Event instrumentation API.
- Event normalization.
- Rule loading.
- Deterministic feature extraction.
- Basic correlation.
- Risk contributions.
- Incident generation.
- Local storage adapter.

Initial event families:

- authentication
- authorization
- request metadata
- session lifecycle
- administrative security events

## Phase 8 — Detection validation

Deliverables:

- Authorized/synthetic scenarios.
- Expected incident outcomes.
- False-positive measurement.
- Threshold tuning.
- Runtime-overhead benchmarks.

## Phase 9 — Passive Back to Sender

Deliverables:

- Evidence preservation.
- Timeline reconstruction.
- Event grouping.
- Indicators.
- Sanitized case reports.
- Authorized replay design for owned test environments.

No automatic retaliation is included.

## Phase 10 — Node.js Runtime

Deliverables:

- Native Node implementation of the shared runtime concepts.
- Equivalent test scenarios to PHP.
- Parity report.

## Phase 11 — Release hardening

Deliverables:

- Installation/configuration docs.
- Performance budgets.
- Package-size measurement.
- Compatibility matrix.
- Rule versioning/update process.
- Release signing/publishing process.
- Security disclosure process.
- Public licensing decision.

## Deferred roadmap

Only after the core is proven:

- Klyvex Hub.
- Hosted multi-site monitoring.
- Managed rule distribution.
- Notifications/integrations.
- Optional AI incident analyst.
- RAG knowledge retrieval.
- ML/anomaly signals.
- IDE/editor integrations.

## Work-order rule

Do not begin a later phase simply because it is more interesting. A phase may be prototyped for research, but production implementation should follow the dependency order above.
