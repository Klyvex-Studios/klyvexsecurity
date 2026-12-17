# Security Policy

Klyvex Shield is security-sensitive software. Vulnerabilities affecting Klyvex Shield's scanners, runtimes, intelligence verification, or CI workflows must be handled through coordinated private disclosure rather than public issue trackers.

## Supported Versions

Klyvex Shield is preparing its initial `0.1.x` release line. Security fixes are applied only to the latest minor/patch release on the active branch:

| Version | Supported | Notes |
| --- | --- | --- |
| `0.1.x` (pre-release / `main`) | Yes | Active v0.1 release-hardening line |
| `< 0.1.0` | No | Unreleased bootstrap snapshots |

## Reporting a Vulnerability

**Do not open a public GitHub issue, discussion, or pull request for an undisclosed vulnerability.** Public reports can expose users before a fix or advisory is ready.

Use **GitHub Private Vulnerability Reporting (Security Advisories)** for this repository:

1. Navigate to the repository's **Security** tab on GitHub.
2. Select **Advisories** -> **Report a vulnerability** (`https://github.com/Klyvex-Studios/klyvexsecurity/security/advisories/new`).
3. Include only **sanitized, synthetic reproduction material** — never paste real production credentials, private keys, customer PII, or live session tokens.

### What to Include in a Report

- Affected component (`codeguard`, `runtime/php`, `runtime/node`, `intelligence`, `specification`, or `.github/workflows`) and version or commit SHA.
- Clear description of the security boundary violated (for example: secret/PII leakage into findings or telemetry, path-traversal or symlink escape, fail-open schema/integrity bypass, ReDoS/unbounded memory consumption, or workflow privilege escalation).
- Minimal synthetic reproduction steps or test fixture.
- Potential impact and any suggested remediation.

## Response & Coordinated Disclosure Timelines

Maintainers operate on best-effort targets for the `0.1.x` open-source release line:

| Milestone | Target Window |
| --- | --- |
| Initial acknowledgment of private report | Within **3 business days** |
| Triage, severity assessment, and scope confirmation | Within **7 business days** |
| Fix development & verification (critical / high) | Target **14–30 days** depending on complexity |
| Fix development & verification (medium / low) | Target **30–60 days** |
| Coordinated public disclosure & GitHub Security Advisory | After a patched release or documented mitigation is available, or **90 days** from report receipt if mutually agreed |

We will coordinate CVE assignment (via GitHub Security Advisories when applicable), release notes, and reporter credit (unless anonymity is requested).

## Safe Harbor & Testing Scope

We welcome good-faith security research against Klyvex Shield's own code and local test environments.

**In scope:**
- Local static scanning (`codeguard/`), CLI behavior, configuration parsing, and Git metadata/blob readers.
- PHP Shield Runtime (`runtime/php/`) and Node.js Shield Runtime (`runtime/node/`) normalization, redaction, correlation bounds, risk scoring, and local storage adapters.
- Offline advisory integrity/schema verification (`intelligence/` and `codeguard/scanners/dependency_inventory.py`).
- Passive Back to Sender evidence sanitization and offline replay-planner safety gates (`codeguard/back_to_sender.py`).
- GitHub Actions workflow supply-chain security (`.github/workflows/`, `.github/scripts/`).

**Out of scope / prohibited:**
- Testing against third-party systems or infrastructure you do not own or have explicit written authorization to test.
- Social engineering, phishing, or denial-of-service against GitHub or maintainer accounts.
- Submitting real secrets, live credentials, or unredacted customer data in proof-of-concept payloads.

Good-faith researchers who follow this policy, avoid accessing or exfiltrating third-party data, and give maintainers reasonable time to remediate before public disclosure will not face legal action from Klyvex Studios for their research on this repository.

## Security Design Expectations

All Klyvex Shield code and contributions must uphold these baseline guarantees:

- Never print, log, or persist raw secrets, private keys, passwords, authorization headers, or session tokens in findings, events, incidents, or CI summaries.
- Treat project files, Git metadata, runtime inputs, manifests, and intelligence bundles as potentially hostile input.
- Fail closed on malformed input, untrusted symlinks, root-escaping paths, schema violations, or missing prerequisites.
- Enforce explicit bounds on filesystem traversal, file sizes, sliding-window memory, and event/finding counts.
- Avoid unsafe deserialization and never construct shell commands from untrusted data.
- Keep local-first, offline-by-default behavior explicit; never add offensive, probing, or retaliatory ("hack-back") functionality.
- Add regression tests for every security fix before release.
