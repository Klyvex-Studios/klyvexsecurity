# Klyvex Shield

Klyvex Shield is a deterministic-first developer security and incident-intelligence ecosystem for web applications.

The project is being designed around two complementary products:

- **Klyvex CodeGuard** — local developer security scanning for secrets, Git mistakes, risky deployment artifacts, configuration issues, dependency concerns, and selected language-aware security patterns.
- **Klyvex Shield Runtime** — application-level security telemetry, deterministic detection, correlation, risk scoring, and explainable incident generation while an application is running.

The core product is intended to work **local-first** without requiring a Klyvex-managed server, permanent external service, or AI API key. AI, RAG, hosted monitoring, and ML are optional later layers rather than the authority for core detection.

## Current status

This repository is in the **Phase 0 / Phase 1 bootstrap stage**. The immediate goal is to freeze the v0.1 product boundary and shared specification before implementing scanner logic.

The first serious release is intentionally narrow. It is not intended to become a WAF, SIEM, antivirus product, full SAST platform, or AI SOC in its first version.

## Planned repository layout

```text
klyvexsecurity/
├── README.md
├── LICENSE
├── docs/
│   ├── PRODUCT_SCOPE.md
│   ├── ARCHITECTURE.md
│   ├── THREAT_MODEL.md
│   ├── PRIVACY_MODEL.md
│   ├── RULE_SPECIFICATION.md
│   ├── TELEMETRY_SPEC.md
│   ├── CONFIDENCE_MODEL.md
│   ├── ROADMAP.md
│   └── SECURITY_BOUNDARIES.md
├── specification/
│   ├── finding.schema.json
│   ├── event.schema.json
│   ├── rule.schema.json
│   ├── incident.schema.json
│   └── risk.schema.json
├── codeguard/
├── runtime/
│   ├── php/
│   └── node/
├── intelligence/
├── tests/
│   ├── fixtures/
│   ├── safe/
│   └── vulnerable/
└── scripts/
```

## v0.1 priorities

The initial CodeGuard rule pack is expected to focus on a small set of high-value checks such as:

1. Sensitive environment files, credentials, or secrets tracked by Git.
2. Sensitive test or production data committed to the repository.
3. Missing or weak detectable CSRF protection in supported frameworks.
4. Sensitive routes lacking detectable application-level rate limiting.
5. Suspicious dynamic-execution or backdoor-like code constructs.
6. Insecure session-cookie and session configuration.
7. Weak session lifecycle handling.
8. Untrusted input reaching HTML output without adequate escaping.
9. Untrusted input reaching dynamic SQL without adequate parameterization.
10. Unsafe file-upload handling.
11. User-controlled filesystem paths and path-traversal risk.

These are **candidate v0.1 rules**, not claims that Klyvex can automatically prove every vulnerability. Each rule must define the evidence it requires, confidence logic, false-positive conditions, remediation, safe fixtures, vulnerable fixtures, and tests before being enabled.

## Core engineering principles

### Deterministic-first

Security conclusions should be reproducible from explicit rules, evidence, thresholds, and correlation logic. The same normalized evidence and rule version should produce the same result. AI may later explain or summarize findings, but it should not be required to decide whether a core rule matched.

### Explainable findings

A finding should answer:

- What was detected?
- Which rule produced the finding?
- What evidence was used?
- How confident is Klyvex?
- What is the severity?
- What should the developer review or change?

### Local-first

Core scanning and runtime detection should be able to operate without sending source code, secrets, or telemetry to Klyvex infrastructure.

### Privacy minimization

Klyvex should collect and store only what is necessary to support the relevant security evidence. Secrets, passwords, authorization headers, session cookies, private keys, and raw credentials should not be stored in findings or telemetry by default.

### Shared specification, native implementations

PHP and Node.js support will be implemented separately, but both must share the same conceptual schemas for events, rules, findings, risk, classifications, and incidents.

## Planned CLI modes

```bash
klyvex scan
klyvex dev
klyvex staged
klyvex ci
```

- `scan` — full project scan.
- `dev` — incremental watch mode.
- `staged` — inspect changes selected for commit.
- `ci` — automation-friendly output and policy-based exit codes.

## High-level roadmap

1. Product boundary, threat model, privacy model, and initial rules.
2. Shared language-neutral schemas and test scenarios.
3. CodeGuard CLI and project discovery.
4. Git, secret, sensitive-file, configuration, and dependency checks.
5. Initial language-aware security rules.
6. Incremental watch mode and CI/pre-commit flows.
7. PHP Shield Runtime MVP.
8. Initial detection and false-positive validation.
9. Passive Back to Sender evidence reconstruction.
10. Node.js Runtime implementation and parity testing.
11. Hardening, documentation, performance measurement, and release preparation.

See `docs/ROADMAP.md` for the detailed engineering sequence.

## Back to Sender

Back to Sender is a **defensive analysis feature**. It is intended to preserve evidence, reconstruct suspicious activity, group related events, and build incident timelines. It must not automatically attack, exploit, probe, or retaliate against an apparent source. Any replay capability must be restricted to a designated environment owned by or explicitly authorized for the user.

## Development rule

Do not broaden a task into "detect every vulnerability." A rule enters the product only after its scope, evidence, limitations, and validation strategy are written down.

## License

Klyvex Shield is licensed under the **Mozilla Public License 2.0 (MPL-2.0)**. See [`LICENSE`](LICENSE) for the full license text.

New source files should use the SPDX identifier `MPL-2.0` or the standard MPL 2.0 source-file notice where appropriate.

## Repository state

The repository is private while the initial architecture and implementation are being developed. The core Klyvex Shield codebase is now designated for release under MPL-2.0; the timing and process for making the repository public will be decided separately during release hardening.
