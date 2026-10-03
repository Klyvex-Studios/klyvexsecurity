# Klyvex Shield Copilot Review Instructions

When reviewing pull requests in this repository, prioritize correctness, security, privacy, deterministic behavior, and scope control over style-only feedback.

Use the repository documentation as the source of truth, especially:

- `docs/PRODUCT_SCOPE.md`
- `docs/WORK_SCHEDULER.md`
- `docs/SECURITY_BOUNDARIES.md`
- `docs/PRIVACY_MODEL.md`
- `docs/RULE_SPECIFICATION.md`
- `docs/TELEMETRY_SPEC.md`
- `docs/CONFIDENCE_MODEL.md`
- `docs/THREAT_MODEL.md`

Flag a pull request when it:

- broadens v0.1 scope without an explicit scope update;
- stores, logs, exposes, or transmits raw secrets, passwords, authorization headers, session cookies/tokens, API keys, private keys, or full `.env` contents;
- weakens local-first operation or makes an external Klyvex service mandatory for core scanning/detection;
- introduces nondeterministic AI behavior into core detection or enforcement;
- turns Back to Sender into probing, retaliation, exploitation, or other offensive behavior;
- enables a security rule without explicit evidence requirements, scope, confidence/severity behavior, false-positive notes, remediation, fixtures, and regression tests;
- changes finding/event/rule/risk/incident schemas in a way that breaks shared PHP/Node semantics;
- adds unsafe command execution, path handling, deserialization, file access, terminal/log rendering, or untrusted-input handling;
- leaks secret values in findings, test output, diagnostics, logs, fixtures, or CI artifacts;
- weakens failure handling, validation, or deterministic exit behavior;
- adds security-sensitive behavior without tests or an authorized/synthetic validation path;
- introduces a dependency or advisory source without considering update strategy, trust, licensing, and failure/staleness behavior.

For CodeGuard changes, verify safe and vulnerable fixtures where applicable and check that findings are bounded claims rather than promises of complete vulnerability detection.

For Runtime changes, verify minimal telemetry, pseudonymous identifiers where identity continuity is required, deterministic rule/risk reasoning, and local operation without raw credential collection.

For documentation-only pull requests, check for contradictions with the existing scope, privacy, threat, scheduler, and security-boundary documents.

Prefer actionable review comments with the affected file/behavior, why it matters, and the smallest safe correction. Do not approve scope expansion merely because it is technically interesting.
