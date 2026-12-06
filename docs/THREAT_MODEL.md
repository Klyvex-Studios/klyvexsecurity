# Threat Model

## Scope

This document defines the initial threats Klyvex Shield is intended to observe or reduce in v0.1. It is not a claim of complete application security coverage.

## Assets to protect

- Application secrets and credentials.
- Source repositories and deployment artifacts.
- User sessions.
- Authentication and authorization boundaries.
- Database access paths.
- File upload and filesystem access paths.
- Administrative routes and actions.
- Security telemetry and incident evidence.

## Primary developer-side threats

### Accidental secret exposure

Examples:

- `.env` tracked or staged by Git.
- Private keys or service-account files committed.
- Hardcoded credentials.
- Secrets copied into test fixtures or example configuration.

### Dangerous deployment artifacts

Examples:

- Database dumps.
- Backup archives.
- Debug logs.
- Development-only files.
- Temporary files that expose implementation or data.

### Unsafe application patterns

Initial supported categories may include:

- Missing/weak CSRF protection.
- Missing detectable rate limiting on sensitive routes.
- Suspicious dynamic execution.
- Session security weaknesses.
- XSS-relevant untrusted-output paths.
- SQL-injection-relevant dynamic query paths.
- Unsafe upload handling.
- Path traversal or unsafe filesystem access.

## Primary runtime threats

- Credential-stuffing or brute-force-like authentication patterns.
- Repeated targeting of multiple accounts.
- Repeated authorization failures.
- Protected-route probing.
- Suspicious request sequences.
- Session misuse or abnormal security-relevant transitions.
- Repeated administrative authentication failures.

## Trust boundaries

### Developer machine

CodeGuard runs with access to the project. It must therefore minimize unnecessary file reads, avoid transmitting project contents by default, and redact secrets in output.

### Application runtime

Shield Runtime executes inside or next to the application. It must not weaken authentication, authorization, input validation, or session controls.

### Local storage

Stored findings and telemetry become sensitive security data. Retention should be bounded and secrets must be minimized/redacted.

### Optional future Klyvex services

Any future hosted Hub is a separate trust boundary and must be opt-in. The local product must not silently change from local-first to cloud-dependent.

## Non-goals

v0.1 does not attempt to guarantee protection against:

- operating-system compromise
- kernel/rootkits
- endpoint malware
- DDoS at infrastructure scale
- all supply-chain attacks
- all application vulnerabilities
- all zero-days
- insider threats with unrestricted legitimate access
- compromise of external identity/cloud providers

## Attacker interaction policy

Klyvex must not automatically retaliate against or exploit an apparent attacker. Back to Sender may preserve and reconstruct received evidence. Replay is allowed only against a designated environment owned by or explicitly authorized for the user.

## Security-tool abuse considerations

Because Klyvex itself processes sensitive projects and security events, the implementation must defend against:

- maliciously crafted source files causing scanner crashes
- path traversal inside scanner inputs
- oversized files/resource exhaustion
- malicious dependency metadata
- untrusted rule/intelligence packs
- log/terminal injection
- secret leakage through diagnostics
- unsafe deserialization

These threats must be included in Klyvex's own test program, not only in the applications it scans.
