# Rule Specification

Every Klyvex rule must be defined before implementation.

## Required metadata

Each rule should contain:

- `id` — stable identifier such as `KLY-GIT-001`.
- `version` — rule version.
- `name` — short human-readable title.
- `category` — Git, secrets, auth, session, XSS, SQL, file, etc.
- `description` — exact concern being checked.
- `scope` — CodeGuard, Runtime, or both.
- `languages` — supported languages.
- `frameworks` — supported frameworks where relevant.
- `severity` — informational, low, medium, high, critical.
- `default_confidence` — initial confidence if the minimum match is satisfied.
- `required_evidence` — fields/signals needed to evaluate the rule.
- `conditions` — deterministic match conditions.
- `exclusions` — conditions that suppress or lower confidence.
- `risk_contribution` — runtime risk contribution where applicable.
- `remediation` — developer guidance.
- `false_positive_notes` — known reasons a match may be harmless.
- `references` — optional standards/advisories used to justify the rule.

## Rule lifecycle

```text
research
 -> draft rule
 -> safe/vulnerable fixtures
 -> deterministic implementation
 -> automated tests
 -> false-positive review
 -> performance test
 -> enabled by default
```

Rules may remain experimental until evidence quality is acceptable.

## Initial candidate rules

### KLY-GIT-001 — sensitive environment/secrets tracked by Git

Goal: identify known sensitive files that are tracked or staged and credential-like material that should not be committed.

Evidence may include file path, Git state, ignore state, credential type, and redacted match information.

### KLY-GIT-002 — sensitive test/production data committed

Goal: detect repository fixtures/artifacts that appear to contain real production-sensitive data rather than synthetic examples.

This rule must be conservative; ordinary test fixtures are valid and should not be treated as vulnerabilities simply because they contain emails or sample tokens.

### KLY-CSRF-001 — missing or weak detectable CSRF protection

Goal: identify supported state-changing, cookie/session-authenticated flows where recognized framework protection is absent or bypassed.

Framework awareness is required before this rule can make strong claims.

### KLY-RATE-001 — sensitive route lacks detectable application-level rate limiting

Goal: identify authentication/admin/recovery routes where no supported in-app throttling mechanism is detectable.

Because rate limiting may exist upstream, static findings should normally be phrased as application-layer evidence and may require review.

### KLY-CODE-001 — suspicious execution/backdoor-like construct

Goal: identify externally influenced data reaching dangerous dynamic execution or similar high-risk constructs.

The rule must not label every use of a dangerous function a confirmed backdoor.

### KLY-SESSION-001 — insecure session cookie/configuration

Potential checks include Secure, HttpOnly, SameSite, inappropriate URL-based session handling, and related supported configuration.

### KLY-SESSION-002 — weak session lifecycle handling

Potential checks include missing session rotation after authentication and failure to invalidate sessions during supported logout flows.

### KLY-XSS-001 — untrusted input reaches HTML output

Goal: detect supported data flows from untrusted sources to HTML output without recognized context-appropriate escaping/sanitization.

### KLY-SQL-001 — untrusted input reaches dynamic SQL

Goal: detect supported flows where untrusted data influences SQL construction and reaches execution without recognized parameterization.

### KLY-FILE-001 — unsafe file upload handling

Potential evidence includes absent size/type restrictions, unsafe filename use, executable upload destinations, and insufficient validation.

### KLY-FILE-002 — user-controlled filesystem path

Goal: identify supported paths where externally influenced values are used to construct filesystem targets without adequate confinement/canonicalization checks.

## Testing contract

Each rule must include:

- at least one vulnerable fixture expected to match
- at least one safe fixture expected not to match
- regression fixtures for discovered false positives
- stable expected finding output
- performance expectations for representative projects

A rule without tests is not release-ready.
