# Klyvex Intelligence

This directory contains compact, versioned security intelligence used by CodeGuard and Shield Runtime.

## Layout

```text
intelligence/
├── advisories/
│   ├── schema.json                  # JSON Schema (Draft 2020-12) for compact advisory bundles
│   └── index.json                   # Compact, versioned offline dependency advisory snapshot
├── classifications/
│   └── categories.json              # Compact finding and advisory classification metadata
├── remediation/
│   └── dependency_guidance.json     # Ecosystem-specific dependency remediation guidance
└── rules/                           # Future deterministic rule packs
```

## Principles

- Rules and intelligence bundles must be independently versioned.
- Intelligence must remain compact enough to distribute alongside CLI releases without bloating package size.
- Raw research datasets, packet captures, screenshots, and multi-hundred-megabyte upstream dumps do not belong in release packages.
- Dependency vulnerability intelligence is updated independently from core CLI releases and verified via SHA-256 digests and schema checks before use.
- Scanning never performs live network requests; it evaluates only local, validated snapshots and fails safely when intelligence is missing, corrupted, hash-mismatched, or stale beyond its TTL.
- Every enabled rule should be traceable to tests and documented evidence.
- Optional future model/intelligence packs must never become mandatory for the local deterministic core.

## Licensing and Attribution

Core Klyvex Shield source code is licensed under **MPL-2.0**.

Dependency advisory data under `intelligence/advisories/` is distributed as a separate data bundle derived from open vulnerability feeds licensed under **CC-BY-4.0**:

- **OSV (Open Source Vulnerabilities)** — <https://osv.dev> (`CC-BY-4.0`)
- **GitHub Advisory Database (GHSA)** — <https://github.com/advisories> (`CC-BY-4.0`)

Klyvex normalizes and compacts selected ecosystem advisories into the Klyvex advisory bundle schema; inclusion does not imply upstream endorsement. See [DEPENDENCY_ADVISORY_STRATEGY.md](../docs/DEPENDENCY_ADVISORY_STRATEGY.md) for the full source selection, licensing, update cadence, integrity verification, and fail-safe specification.
