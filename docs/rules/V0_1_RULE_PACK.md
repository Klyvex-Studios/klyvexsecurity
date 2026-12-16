# Klyvex CodeGuard v0.1 Rule Pack

Status: **FROZEN CANDIDATE DEFINITIONS**

This document completes the definition work for the initial v0.1 CodeGuard candidate rules. It does not enable any rule by itself. A rule may be implemented, tested, measured, and promoted only after it satisfies the rule-admission gate in `docs/RULE_SPECIFICATION.md` and `docs/V0_1_SCOPE_REVIEW.md`.

## Shared conventions

- Findings are bounded observations, not proof that an application is secure or vulnerable in every context.
- Evidence must be explainable and reproducible.
- Secret values are always redacted; findings may retain only the minimum fingerprint/preview needed to identify the location safely.
- Severity and confidence are independent.
- Framework-aware rules must report unsupported frameworks as unsupported rather than guessing.
- Safe and vulnerable fixtures must use synthetic credentials/data only.

## KLY-GIT-001 — Sensitive environment/secrets tracked by Git

**Category:** Git / secrets  
**Initial scope:** Language-agnostic repositories; PHP and Node.js projects are the primary v0.1 targets.  
**Purpose:** Detect sensitive environment/configuration files or credential-bearing artifacts already tracked or staged by Git.

**Required evidence**
- Git reports the path as tracked or staged; and
- the path matches a sensitive-file policy or the file contains a supported credential indicator.

**Default severity:** High when a credential-bearing or production environment file is tracked; Medium for sensitive configuration without direct credential evidence.  
**Default confidence:** Confirmed for known sensitive file paths tracked by Git; Likely for content-based indicators after redaction.

**False-positive / exclusion notes**
- Explicitly safe examples such as `.env.example` containing placeholders are excluded when values are recognized as non-secret placeholders.
- Generated fixture repositories are excluded only when the fixture itself is the intended scan target.

**Remediation**
- Remove the file from Git tracking/history as appropriate, rotate exposed credentials, add the correct ignore rule, and verify deployment secret management.

**Planned fixtures/tests**
- `tests/fixtures/safe/git-sensitive-files/`
- `tests/fixtures/vulnerable/git-sensitive-files/`
- Assert no raw secret value appears in finding JSON, terminal output, logs, or snapshots.

## KLY-GIT-002 — Sensitive test/production data committed

**Category:** Git / data exposure  
**Initial scope:** Language-agnostic repositories.  
**Purpose:** Detect committed files that appear to contain real-looking production exports, personal data samples, database dumps, logs, backups, or sensitive test data.

**Required evidence**
- Git-tracked/staged file; and
- one or more supported sensitive-data indicators such as production dump format, credential field names plus non-placeholder values, or configured data-classification patterns.

**Default severity:** High for production-like dumps/backups; Medium for smaller sensitive data samples.  
**Default confidence:** Likely by default; Confirmed only when file type and evidence are unambiguous.

**False-positive / exclusion notes**
- Synthetic fixtures, documented anonymized samples, empty schemas, and placeholder-only files may be excluded when the evidence proves they are synthetic.

**Remediation**
- Remove the data from version control/history where necessary, rotate any exposed credentials, replace with synthetic/anonymized fixtures, and enforce repository data-handling policy.

**Planned fixtures/tests**
- Safe synthetic CSV/JSON/SQL fixtures.
- Vulnerable production-like dump/log fixtures using fake identities only.

## KLY-CSRF-001 — Missing or weak detectable CSRF protection

**Category:** Web request integrity  
**Initial scope:** Explicit adapters only: Laravel applications and Express applications where a recognized CSRF middleware/configuration pattern is present or expected. Generic PHP/Node projects are not automatically classified as vulnerable without framework evidence.  
**Purpose:** Detect supported state-changing routes whose framework configuration lacks a recognized CSRF control or contains a demonstrably unsafe exclusion.

**Required evidence**
- Supported framework identified;
- state-changing route or action identified; and
- expected framework CSRF protection is absent, disabled, or explicitly bypassed for that route according to the adapter.

**Default severity:** High for authenticated state-changing routes; Medium for lower-impact actions.  
**Default confidence:** Likely by default; Confirmed only for explicit disable/bypass configuration.

**False-positive / exclusion notes**
- Token-authenticated stateless APIs, webhook endpoints with a separate verified integrity mechanism, and routes intentionally outside browser-cookie auth require adapter-aware exclusions.

**Remediation**
- Enable the framework CSRF mechanism, remove unsafe exclusions, or document and verify an equivalent integrity mechanism for stateless endpoints.

**Planned fixtures/tests**
- Laravel safe/vulnerable route + middleware fixtures.
- Express safe/vulnerable middleware fixtures for the explicitly supported stack.

## KLY-RATE-001 — Sensitive route lacks detectable application-level rate limiting

**Category:** Abuse resistance  
**Initial scope:** Laravel and Express route/middleware configurations with explicit adapters.  
**Purpose:** Flag sensitive authentication, password-reset, token, or high-impact administrative endpoints where no recognized application-level rate-limit control can be detected.

**Required evidence**
- Supported framework identified;
- route classified by explicit rule metadata as sensitive; and
- no recognized limiter is attached at route/group/global level.

**Default severity:** Medium; High for authentication/token issuance where brute-force/abuse exposure is direct.  
**Default confidence:** Requires Review or Likely depending on how completely the framework adapter can resolve middleware inheritance.

**False-positive / exclusion notes**
- An upstream reverse proxy/API gateway may enforce limits that static project analysis cannot observe. Findings must say that external controls may exist.

**Remediation**
- Add an application or gateway rate-limit policy appropriate to the endpoint and document any external enforcement that Klyvex cannot infer.

**Planned fixtures/tests**
- Route-level, group-level, and global limiter fixtures.
- External-control-only fixture expected to remain `Requires Review`, not `Confirmed`.

## KLY-CODE-001 — Suspicious dynamic-execution/backdoor-like construct

**Category:** Suspicious code  
**Initial scope:** PHP and Node.js syntax patterns with deliberately narrow signatures.  
**Purpose:** Detect high-risk dynamic execution or obfuscated constructs commonly associated with backdoors while avoiding claims about developer intent.

**Required evidence**
- Supported dangerous execution primitive; and
- at least one strengthening signal such as user-controlled input, decoding/obfuscation chain, hidden file write, or suspicious request-to-execution path detectable by the bounded rule.

**Default severity:** High/Critical depending on primitive and evidence.  
**Default confidence:** Possible for primitive-only matches; Likely/Confirmed only when strengthening evidence is explicit.

**False-positive / exclusion notes**
- Build tools, template engines, test harnesses, REPL/admin utilities, and intentionally dynamic plugin systems may legitimately use dangerous primitives.

**Remediation**
- Remove unnecessary dynamic execution, constrain inputs, use explicit allowlists/APIs, and review the code path manually.

**Planned fixtures/tests**
- Safe test-runner/plugin examples.
- Vulnerable request-to-execution examples using harmless commands only.

## KLY-SESSION-001 — Insecure session cookie/configuration

**Category:** Session security  
**Initial scope:** Laravel session configuration; Express session middleware configuration; selected generic PHP session directives where statically resolvable.  
**Purpose:** Detect insecure cookie/session configuration such as missing secure transport flags in production-oriented configuration or weak same-site/http-only settings where the framework exposes them.

**Required evidence**
- Supported configuration identified; and
- one or more required security properties are explicitly disabled or detectably unsafe for the target environment.

**Default severity:** Medium/High depending on property and environment.  
**Default confidence:** Confirmed for explicit unsafe values; Likely when environment resolution is partial.

**False-positive / exclusion notes**
- Local development configuration must not be treated as production unless environment evidence supports that conclusion.

**Remediation**
- Use secure cookie transport, HTTP-only where appropriate, an appropriate SameSite policy, strong session secrets, and production-safe framework settings.

**Planned fixtures/tests**
- Environment-specific safe/vulnerable config fixtures for Laravel/Express/generic PHP.

## KLY-SESSION-002 — Weak session lifecycle handling

**Category:** Session security  
**Initial scope:** Laravel/Express and bounded PHP/Node patterns where login/logout/session rotation calls are statically visible.  
**Purpose:** Detect explicitly supported flows that authenticate a user without a recognized session identifier rotation, or logout flows that fail to invalidate/destroy the session according to the adapter.

**Required evidence**
- Supported authentication/session pattern identified; and
- lifecycle action is detectably missing in the same supported flow.

**Default severity:** High for missing post-auth rotation; Medium/High for incomplete logout invalidation.  
**Default confidence:** Likely; Confirmed only when the adapter resolves the full supported flow.

**False-positive / exclusion notes**
- Authentication implemented in a custom abstraction outside adapter visibility must return `Requires Review` or no finding, not a false certainty.

**Remediation**
- Rotate/regenerate session identifiers after authentication and invalidate/destroy sessions/tokens on logout using framework-supported APIs.

**Planned fixtures/tests**
- Safe and vulnerable login/logout flow fixtures with wrapper/abstraction cases to test confidence downgrades.

## KLY-XSS-001 — Untrusted input reaches HTML output without adequate escaping

**Category:** Injection / output encoding  
**Initial scope:** Bounded PHP output patterns and supported Laravel/Express template adapters. v0.1 does not claim whole-program taint analysis.  
**Purpose:** Detect supported direct or short-path flows from recognized untrusted input to HTML output without a recognized escaping/sanitization boundary.

**Required evidence**
- Recognized untrusted input source;
- supported data-flow pattern within the bounded analyzer; and
- recognized HTML output sink without an accepted escaping/sanitization operation.

**Default severity:** High for authenticated/privileged or stored-content sinks; Medium/High otherwise.  
**Default confidence:** Likely for bounded direct flows; Possible/Requires Review for partial flows.

**False-positive / exclusion notes**
- Framework auto-escaping, context-specific encoders, trusted constants, and validated rich-text sanitizers must be recognized by the adapter before raising confidence.

**Remediation**
- Use context-appropriate output encoding, framework auto-escaping, and vetted sanitization for intentionally permitted HTML.

**Planned fixtures/tests**
- Direct echo/template safe/vulnerable cases.
- Auto-escaped template cases expected to remain clean.

## KLY-SQL-001 — Untrusted input reaches dynamic SQL without adequate parameterization

**Category:** Injection / database  
**Initial scope:** Bounded PHP database APIs and supported Laravel/Node/Express database-call patterns where query construction is statically visible. v0.1 does not claim complete taint analysis.  
**Purpose:** Detect supported direct/short-path construction of SQL text from recognized untrusted input followed by execution without parameter binding.

**Required evidence**
- Recognized untrusted input source;
- supported concatenation/interpolation path into SQL text; and
- recognized execution sink without parameterized binding.

**Default severity:** Critical/High depending on reachable operation.  
**Default confidence:** Likely for direct supported flows; Confirmed only when interpolation and execution are unambiguous.

**False-positive / exclusion notes**
- Parameterized queries, safe query builders, constant-only fragments, and validated allowlisted identifiers must not be reported as equivalent to raw input interpolation.

**Remediation**
- Use parameterized statements/query-builder bindings; use strict allowlists for identifiers that cannot be parameterized.

**Planned fixtures/tests**
- PDO/MySQLi-style safe/vulnerable PHP examples.
- Supported Node query API safe/vulnerable examples.

## KLY-FILE-001 — Unsafe file-upload handling

**Category:** File handling  
**Initial scope:** PHP upload APIs and Laravel/Express upload middleware where validation/storage behavior is statically detectable.  
**Purpose:** Detect upload flows missing one or more critical supported controls such as server-side type validation, generated/non-user-controlled storage names, storage outside executable/public paths, or explicit size restrictions where the adapter can establish them.

**Required evidence**
- Recognized upload source; and
- recognized storage/use sink; and
- one or more required supported controls are explicitly absent or bypassed.

**Default severity:** High; Critical only when the rule can establish executable/public placement plus attacker-controlled content/name.  
**Default confidence:** Likely; Confirmed for explicit dangerous storage configuration.

**False-positive / exclusion notes**
- Validation/storage may occur in a custom service outside local analyzer visibility. Findings must identify exactly which control was not detected.

**Remediation**
- Validate content server-side, enforce size/type policy, generate storage names, keep uploads non-executable and outside unsafe public paths, and serve through controlled handlers where practical.

**Planned fixtures/tests**
- Safe generated-name/private-storage fixture.
- Vulnerable original-name/public-executable-path fixture using harmless text payloads.

## KLY-FILE-002 — User-controlled filesystem/path-traversal risk

**Category:** File handling  
**Initial scope:** Bounded PHP and Node.js filesystem APIs with direct/short-path user-input flows.  
**Purpose:** Detect recognized untrusted input used to construct filesystem paths without an accepted containment/allowlist check.

**Required evidence**
- Recognized untrusted input source;
- supported path construction flow; and
- filesystem read/write/delete sink without recognized canonicalization plus containment/allowlist enforcement.

**Default severity:** High for write/delete; Medium/High for read depending on target exposure.  
**Default confidence:** Likely for direct supported flows; Possible/Requires Review for partial flows.

**False-positive / exclusion notes**
- Strong allowlists, resolved-path containment checks, fixed lookup maps, and framework storage abstractions with proven containment reduce or eliminate the finding.

**Remediation**
- Resolve/canonicalize paths safely, enforce containment within an intended base directory, use allowlists/opaque IDs, and avoid direct use of request values as filesystem paths.

**Planned fixtures/tests**
- Safe resolved-path containment examples.
- Vulnerable traversal-style examples using fixture directories only.

## Promotion rule

A candidate above becomes default-enabled only after implementation demonstrates:

1. stable rule ID/version;
2. supported-language/framework boundaries;
3. evidence and confidence behavior matching this document;
4. safe and vulnerable fixtures;
5. regression tests;
6. secret-safe output where relevant;
7. false-positive review;
8. performance/security review; and
9. remediation/coverage documentation.

Until then, a candidate may remain specification-only, experimental, or default-off.