# Klyvex Shield v0.1 Scope Review

Status: **FROZEN for implementation**

This review is the completion record for scheduler work item 1: **Freeze v0.1 scope and rule candidates**. It records the reviewed product, threat, privacy, and security boundaries that implementation work must preserve.

## Reviewed source documents

- `docs/PRODUCT_SCOPE.md`
- `docs/THREAT_MODEL.md`
- `docs/PRIVACY_MODEL.md`
- `docs/SECURITY_BOUNDARIES.md`
- `docs/RULE_SPECIFICATION.md`
- `docs/CONFIDENCE_MODEL.md`

## Frozen target

Klyvex Shield v0.1 targets individual developers and small teams building PHP or Node.js web applications without requiring a dedicated security engineer.

The release has two local-first surfaces:

1. **CodeGuard** for developer-controlled repository, configuration, dependency, and selected source-code security checks.
2. **Shield Runtime** for deterministic application-level telemetry, rule evaluation, correlation, risk scoring, and explainable incidents.

PHP Runtime is implemented before Node Runtime. Both implementations must share the language-neutral specification rather than sharing runtime code.

## Frozen v0.1 capability boundary

Included:

- local CodeGuard CLI
- full, staged/pre-commit, CI, and incremental development scanning
- Git, sensitive-file, secret/credential, configuration, and deployment-artifact checks
- dependency inventory with an updateable advisory strategy
- a deliberately small validated language/framework-aware rule set
- PHP Runtime first, followed by Node Runtime parity
- deterministic runtime rules, correlation, risk scoring, explainable incidents, and local-first storage
- passive Back to Sender evidence reconstruction

Deferred from v0.1:

- full WAF or SIEM replacement
- antivirus/EDR
- autonomous penetration testing or offensive retaliation
- mandatory hosted Klyvex services
- AI as an enforcement authority
- large-scale ML profiling
- complete SAST coverage across languages/frameworks
- hosted multi-tenant dashboard
- browser or IDE extensions

Adding a deferred capability requires an explicit scope revision; it must not happen as incidental implementation work.

## Frozen candidate rule set

The initial rule candidates are:

| Rule ID | Candidate detection |
|---|---|
| KLY-GIT-001 | Sensitive environment/secrets tracked by Git |
| KLY-GIT-002 | Sensitive test/production data committed |
| KLY-CSRF-001 | Missing or weak detectable CSRF protection in explicitly supported frameworks |
| KLY-RATE-001 | Sensitive route lacks detectable application-level rate limiting |
| KLY-CODE-001 | Suspicious dynamic-execution/backdoor-like construct |
| KLY-SESSION-001 | Insecure session cookie/configuration |
| KLY-SESSION-002 | Weak session lifecycle handling |
| KLY-XSS-001 | Untrusted input reaches HTML output without adequate escaping |
| KLY-SQL-001 | Untrusted input reaches dynamic SQL without adequate parameterization |
| KLY-FILE-001 | Unsafe file-upload handling |
| KLY-FILE-002 | User-controlled filesystem/path-traversal risk |

These are candidates, not universal vulnerability claims. A candidate may remain experimental or default-off until its evidence model and validation satisfy the rule definition of done.

## Security and evidence constraints

Implementation must preserve these constraints:

- Findings state bounded observations; absence of a finding never proves an application secure.
- Secrets and credentials are redacted in findings and diagnostics.
- Core scanning and runtime detection work without sending source or telemetry to Klyvex infrastructure.
- Runtime collection is minimized; plaintext passwords, authorization headers, session cookies/tokens, API keys, private keys, and full `.env` contents are not stored by default.
- Runtime identity continuity should use a configurable pseudonymous representation once the keyed-hash design is specified.
- Back to Sender remains defensive: evidence preservation, grouping, reconstruction, reporting, and authorized-environment replay only.
- Core enforcement remains deterministic-first. Optional AI may explain or summarize but is not required to decide core matches.
- Klyvex itself must be tested against malicious scanner inputs, resource exhaustion, terminal/log injection, unsafe deserialization, untrusted intelligence, and diagnostic secret leakage.

## Rule admission gate

A v0.1 rule is not complete until it has all of the following:

- stable ID and version
- explicitly supported language/framework scope
- evidence requirements
- severity and confidence behavior
- known false-positive conditions
- safe fixture
- vulnerable fixture
- automated regression tests
- remediation guidance
- coverage-boundary documentation

Rules that cannot meet this gate are not promoted merely to increase rule count.

## Review findings

The reviewed documents are consistent on the major product boundary: local-first operation, deterministic core decisions, bounded findings, privacy minimization, PHP-first runtime delivery, and defensive-only Back to Sender behavior.

No scope conflict was found that blocks the shared-schema phase. The next scheduler item may therefore finalize and validate the shared schemas against representative examples.

## Change control

This freeze is a baseline, not a prohibition on future product evolution. Any material v0.1 scope change should:

1. identify the reason for the change;
2. update the affected product/threat/privacy/security document;
3. update this review record;
4. update dependent schemas/rules/tests where required; and
5. be reviewed before implementation broadens.
