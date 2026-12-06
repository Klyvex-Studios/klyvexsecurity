# Security Boundaries

## What Klyvex Shield is

Klyvex Shield is a developer-focused security toolkit for identifying selected developer/configuration weaknesses and observing security-relevant application behavior.

## What it does not replace

Installing Klyvex does not replace:

- correct authentication
- correct authorization
- input validation
- output encoding
- parameterized database access
- secure session management
- dependency maintenance
- operating-system and container security
- TLS
- network and infrastructure protections
- backups and disaster recovery
- secure development review

## Findings are bounded claims

A Klyvex finding must state what was observed rather than making a broader claim than the evidence supports.

Preferred:

> `.env.production` is tracked by Git and matches the sensitive-file policy.

Avoid:

> Your entire application is compromised.

Preferred:

> No supported application-level limiter was detected on this login route. Verify upstream protection.

Avoid:

> This endpoint definitely has no rate limiting anywhere.

## Back to Sender boundary

Allowed:

- preserve incoming evidence
- normalize suspicious sequences
- reconstruct timelines
- group related activity
- derive indicators
- produce defensive reports
- replay sanitized patterns only in a designated owned/authorized environment

Not allowed by product design:

- automatic exploitation of the apparent source
- destructive retaliation
- credential attacks against third parties
- scanning unrelated third-party systems without authorization

## AI boundary

Optional AI may:

- explain findings
- summarize incidents
- suggest remediation
- compare related cases
- retrieve relevant security knowledge

AI must not be required to make core deterministic enforcement decisions in v0.1.

## Coverage boundary

No finding does not mean no vulnerability. Documentation and CLI output should make it possible to identify which rules, languages, frameworks, and files were actually covered by a scan.
