# Klyvex Shield v0.1 Product Scope

## Purpose

Klyvex Shield exists to reduce security mistakes that small developers and fast-moving web teams commonly miss before and after deployment.

The product has two complementary surfaces:

1. **CodeGuard** finds developer-controlled weaknesses before or around deployment.
2. **Shield Runtime** observes security-relevant application behavior after deployment and turns related signals into explainable incidents.

## Initial target user

The initial target is a developer or small development team building PHP or Node.js web applications who may not have a dedicated security engineer.

The first implementation should prioritize practical developer workflows rather than enterprise SOC workflows.

## v0.1 includes

- Local CodeGuard CLI.
- Full scan mode.
- Incremental development/watch mode.
- Staged/pre-commit scanning.
- CI-friendly scanning and exit codes.
- Git and sensitive-file checks.
- Secret and credential indicators with redacted evidence.
- Configuration and deployment-artifact checks.
- Dependency inventory with an updateable advisory strategy.
- A small, validated set of language/framework-aware checks.
- PHP Shield Runtime first.
- Deterministic runtime rules.
- Basic correlation and risk scoring.
- Explainable incident records.
- Local-first storage.
- Passive Back to Sender evidence reconstruction.

## v0.1 does not include

The following are explicitly deferred unless they become necessary for the core MVP:

- Full web application firewall.
- General-purpose SIEM replacement.
- Antivirus/EDR.
- Automated offensive counterattack.
- General autonomous pentesting.
- AI as the authority for enforcement.
- Mandatory hosted Klyvex cloud.
- Large-scale ML behavioral profiling.
- Full SAST coverage across all languages/frameworks.
- Hosted multi-tenant dashboard.
- Browser extension.
- IDE extension.

## Candidate initial rule pack

The first rules to specify and validate are:

- KLY-GIT-001 — sensitive environment/secrets tracked by Git.
- KLY-GIT-002 — sensitive test/production data committed.
- KLY-CSRF-001 — missing or weak detectable CSRF protection.
- KLY-RATE-001 — sensitive route lacks detectable application rate limiting.
- KLY-CODE-001 — suspicious execution/backdoor-like construct.
- KLY-SESSION-001 — insecure session cookie/configuration.
- KLY-SESSION-002 — weak session lifecycle handling.
- KLY-XSS-001 — untrusted input reaches HTML output without adequate escaping.
- KLY-SQL-001 — untrusted input reaches dynamic SQL without adequate parameterization.
- KLY-FILE-001 — unsafe file upload handling.
- KLY-FILE-002 — user-controlled filesystem/path traversal risk.

## Definition of done for a v0.1 rule

A rule is not considered implemented merely because code exists. It must have:

- Stable rule ID and version.
- Supported languages/frameworks.
- Clear evidence requirements.
- Severity and confidence behavior.
- Known false-positive conditions.
- Safe fixture.
- Vulnerable fixture.
- Automated tests.
- Remediation guidance.
- Coverage boundary documentation.

## Product promise boundary

Klyvex should never imply that absence of a finding proves an application is secure. Findings must describe what was actually observed and the limits of that observation.
