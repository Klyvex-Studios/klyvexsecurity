# Hybrid Protection Architecture: Open Core vs. Private Server Capabilities

**Applies to:** Klyvex Security (`klyvex-codeguard` on PyPI, `klyvex-security` on npm, `klyvex-studios/klyvex-security` on Composer)  
**Homepage:** <https://security.klyvex-studios.tech>  
**License:** Mozilla Public License 2.0 (`MPL-2.0`) for open-source client code; `CC-BY-4.0` for public offline advisory snapshots.

---

## 1. Engineering Reality: Why Client-Side Public Packages Cannot Be Non-Reverse-Engineerable

Any code distributed in public npm (`klyvex-security`), Packagist/Composer (`klyvex-studios/klyvex-security`), or PyPI (`klyvex-codeguard`) packages **cannot be made non-reverse-engineerable**:

1. **Execution environment reality:** Node.js, PHP, and Python packages execute on the developer's or customer's machine as readable source files (`.js`, `.php`, `.py`) and JSON rules inside `node_modules/`, `vendor/`, or `site-packages/`. Even minification, bundling, or bytecode compilation is trivially decompiled or instrumented at runtime.
2. **Kerckhoffs's principle:** Security controls must remain sound even when an attacker has the complete source code of the client scanner and runtime rules. Relying on hidden client-side regexes or hardcoded thresholds for security is security by obscurity and breaks the moment an attacker runs `npm install klyvex-security`.
3. **License obligations (`MPL-2.0`):** Under MPL-2.0 Section 3.1/3.2, Covered Software distributed in executable or source form must remain available in Source Code Form. Attempting to ship closed/obfuscated MPL-2.0 code inside the open-source package violates both user trust and open-source norms.
4. **Secret-handling boundary:** Never embed private signing keys, proprietary scoring weights, or API credentials inside client packages — anyone can extract them from the published tarball.

---

## 2. Recommended Hybrid Architecture (`klyvexsecurity` Open Core + `security.klyvex-studios.tech` Cloud)

To protect genuinely proprietary detection IP, premium threat intelligence, and paid analytics **without** compromising the local-first, auditable open core:

```text
+-------------------------------------------------------------------+
|  OPEN CORE (MPL-2.0 — Public PyPI / npm / Packagist / GitHub)     |
|                                                                   |
|  * CodeGuard CLI (Git metadata, .gitignore, offline OSV/GHSA)     |
|  * PHP & Node.js Shield Runtime (KLY-RT-001..005, HMAC-SHA256)    |
|  * Strict local PII/secret redaction BEFORE any data leaves host  |
|  * Draft 2020-12 JSON Schemas + SHA-256 / Ed25519 signature checks|
+---------------------------------+---------------------------------+
                                  |
         Optional, opt-in HTTPS   |  (Zero network calls by default;
         (Signed payloads +       |   pseudonymized events/digests only,
          Bearer/mTLS API token)  |   never raw secrets or source code)
                                  v
+-------------------------------------------------------------------+
|  PRIVATE SERVER API (https://security.klyvex-studios.tech)        |
|  * Closed-source repository; never published to npm/PyPI/Packagist|
|                                                                   |
|  * Proprietary multi-signal correlation & ML/behavioral scoring   |
|  * Curated commercial threat-intel / IP & ASN reputation feeds    |
|  * Private Ed25519 signing keys for signed rule/manifest updates  |
|  * Cross-tenant incident analytics, dashboards, & alerting        |
+-------------------------------------------------------------------+
```

### Separation of Responsibilities

| Capability | Where It Lives | Why |
| --- | --- | --- |
| **Deterministic local hygiene & baseline runtime rules** | Public `klyvexsecurity` (`MPL-2.0`) | Must work offline/air-gapped (`local-first`), stay auditable, and never require an account or AI key. |
| **Client-side redaction & HMAC pseudonymization** | Public `klyvexsecurity` (`MPL-2.0`) | Must run **before** any telemetry leaves the host so customers can inspect and trust privacy guarantees. |
| **Release & intelligence verification (public key / SHA-256)** | Public `klyvexsecurity` (`MPL-2.0`) | Public keys and SHA-256 verification belong in the client; only the **private signing key** must stay secret on the server/CI HSM. |
| **Proprietary heuristics, paid threat-intel feeds, fleet analytics** | Private API under `https://security.klyvex-studios.tech` | Attackers and competitors cannot inspect server-side models, feeds, or scoring logic via `node_modules/` or `vendor/`. |

---

## 3. Client Integrity Hardening (What *Is* Worth Doing in Open Packages)

Even though public client code is readable, you **should** protect users against **supply-chain tampering and spoofed updates**:

1. **Cryptographic Release Provenance:** Publish PyPI wheels with Sigstore/PEP 740 Trusted Publishing, npm tarballs with `--provenance` (`npm audit signatures`), and signed Git tags (`git tag -s`).
2. **Manifest Integrity Verification:** `UpdateClient` (`runtime/php` and `runtime/node`) enforces HTTPS-only endpoints (outside explicit `--allow-insecure-localhost` testing) and validates `updates/manifest.json` structure + SHA-256 digests (`intelligence.sha256`). For v0.2+, pair `manifest.json` with an **Ed25519 detached signature** verified against a pinned public key shipped in the client while keeping the private signing key strictly in a hardware-backed/HSM CI signer.
3. **Fail-Closed Local Intelligence:** `codeguard/scanners/dependency_inventory.py` rejects symlinks, oversized manifests (`> 2 MiB` / `> 4 MiB`), schema errors, and SHA-256 mismatches (`KLY-DEP-002`) instead of silently skipping checks.
