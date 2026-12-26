# Dependency Advisory Intelligence Strategy

## 1. Purpose and Design Principles

CodeGuard performs local-first, deterministic security analysis during `klyvex scan`, `klyvex staged`, and `klyvex ci`. Dependency vulnerability scanning must uphold the same security, privacy, and honesty guarantees defined in [SECURITY_BOUNDARIES.md](SECURITY_BOUNDARIES.md) and [CONFIDENCE_MODEL.md](CONFIDENCE_MODEL.md):

- **Offline-by-default execution:** Scanning never makes live network calls, queries third-party APIs, or invokes package manager binaries (`npm`, `composer`, `pip`).
- **Compact, independently updateable intelligence:** Advisory snapshots live under `intelligence/advisories/` and carry their own version independent of core CLI releases.
- **Bounded claims and evidence quality:** Exact lockfile resolutions produce `confirmed` matches; range-only manifest specifiers produce `possible` or `requires_review` findings.
- **Fail-safe degradation:** Missing, untrusted, corrupted, hash-mismatched, or stale intelligence never produces a silent "clean" report. Unsupported ecosystem manifests are explicitly reported as unscanned.

---

## 2. Primary Advisory Source Selection

### Selected Sources for v0.1 Core

Klyvex Shield v0.1 compiles its compact offline advisory snapshots from two complementary open vulnerability databases:

1. **OSV (Open Source Vulnerabilities)** — <https://osv.dev> (`CC-BY-4.0`)
2. **GitHub Advisory Database (GHSA)** — <https://github.com/advisories> (`CC-BY-4.0`)

### Rationale

| Criterion | OSV + GHSA | NVD-Only | Proprietary Commercial Feed |
|---|---|---|---|
| **Ecosystem-native package coordinates** (`npm`, `Packagist`, `PyPI`) | Yes — canonical ecosystem and package names | No — relies on CPE strings requiring error-prone heuristic mapping | Yes |
| **Machine-readable version ranges** | Yes — structured affected/fixed intervals per release branch | Partial — often prose or coarse CPE ranges | Yes |
| **Coverage of non-CVE ecosystem advisories** (`GHSA-*`, `PYSEC-*`, PHP advisories) | Yes — aggregates GHSA, PyPA, FriendsOfPHP, and ecosystem feeds | No — CVE-only and subject to NVD enrichment backlogs | Yes |
| **Offline redistribution without API keys or paywalls** | Yes — `CC-BY-4.0` open data snapshots | Public domain, but requires local enrichment and CPE mapping | No — licensing forbids open redistribution in OSS core |
| **Suitable for v0.1 local-first core** | **Yes (selected)** | No (insufficient alone; CVEs kept as cross-reference aliases only) | No (not required for v0.1 core) |

### Why NVD-Only Is Insufficient

- **CPE-to-package mismatch:** NVD identifies software via Common Platform Enumeration (CPE) URIs rather than package registry identifiers (`lodash`, `guzzlehttp/guzzle`, `requests`). Heuristic CPE matching generates both missed vulnerabilities (false negatives) and wrong-package alerts (false positives).
- **Enrichment lag and coverage gaps:** NVD tracks only CVE-numbered vulnerabilities and has experienced prolonged CPE enrichment backlogs, leaving newly disclosed or non-CVE ecosystem advisories unmatchable.
- **Role in Klyvex:** CVE identifiers appear only as secondary `aliases` and reference metadata inside OSV/GHSA-derived records, never as the primary matching corpus.

### Why No Proprietary Paid Feed Is Required for v0.1 Core

- OSV and GHSA already provide high-signal, maintainer-reviewed, ecosystem-native advisories for all three v0.1 supported ecosystems (`npm`, `Packagist`, `PyPI`).
- Requiring a paid API key or vendor subscription would violate Klyvex Shield's local-first, offline-capable open-source core design.
- Optional third-party or enterprise intelligence packs may be supported in future versions through the same local bundle schema, but will never become mandatory for deterministic v0.1 scanning.

---

## 3. Licensing and Redistribution Constraints

### MPL-2.0 Core Code + CC-BY-4.0 Advisory Data

- **Klyvex Shield core source code** (`codeguard/`, runtime modules, CLI, tests) is licensed under the **Mozilla Public License 2.0 (MPL-2.0)**.
- **OSV and GHSA advisory data** are licensed under **Creative Commons Attribution 4.0 International (CC-BY-4.0)**.
- **Compatibility boundary:** MPL-2.0 is a file-level copyleft license (Section 3.3 permits distributing a Larger Work combining MPL-2.0 Covered Software with separate files under other licenses). To keep license boundaries unambiguous:
  1. Advisory data **must** reside exclusively in standalone data files under `intelligence/advisories/` (never embedded as hardcoded tables inside MPL-2.0 `.py` source files).
  2. Every distributed snapshot (`intelligence/advisories/index.json`) **must** declare `"license": "CC-BY-4.0"`, an explicit `"attribution"` notice, and structured `"sources"` entries naming upstream feeds, canonical URLs, and license URLs.
  3. `intelligence/README.md` **must** preserve upstream attribution and clearly note that Klyvex compacts and normalizes records without implying upstream endorsement.
  4. Non-commercial (`CC-BY-NC`), share-alike-incompatible, or proprietary vendor feeds **must not** be merged into the default v0.1 bundle.

---

## 4. Compact Intelligence Bundle Format

Advisory intelligence lives under `intelligence/`:

```text
intelligence/
├── advisories/
│   ├── schema.json                  # Draft 2020-12 JSON Schema
│   └── index.json                   # Compact offline advisory snapshot
├── classifications/
│   └── categories.json              # Category metadata lookup
└── remediation/
    └── dependency_guidance.json     # Ecosystem-specific remediation guidance
```

Each `index.json` snapshot conforms to [`intelligence/advisories/schema.json`](../intelligence/advisories/schema.json) with required top-level fields:

- `schema_version`: Bundle schema SemVer (e.g., `"0.1.0"`).
- `intelligence_version`: Independent CalVer snapshot version (e.g., `"2026.12.16.1"`).
- `generated_at`: UTC RFC 3339 build timestamp.
- `ttl_seconds`: Freshness validity window in seconds (default `604800` = 7 days for bundled offline snapshots).
- `license`: `"CC-BY-4.0"`.
- `sources`: Provenance and license metadata for upstream feeds.
- `advisories`: Array of normalized advisory records containing `id`, `ecosystem`, `package`, `affected_ranges`, `fixed_version`, `severity`, `summary`, and `references` (plus optional `aliases` and `category`).

Each entry in `affected_ranges` is a comma-separated conjunction (`AND`) of version comparators (`<`, `<=`, `>`, `>=`, `==`, `!=`), and multiple entries in `affected_ranges` form a disjunction (`OR`) across release branches (for example `["<1.26.18", ">=2.0.0, <2.0.7"]`).

---

## 5. Update Cadence, Immutability, Integrity, and Local Cache Behavior

### Independent Update Path

- Advisory bundles are versioned independently from `codeguard` CLI releases using `intelligence_version` (`YYYY.MM.DD.N`).
- Developers and CI pipelines can update or pin a local snapshot path (`advisory_path`) without upgrading the core scanner binary, keeping CI builds reproducible and air-gapped environments workable.

### Update Cadence and TTL

- **Published snapshot cadence:** Automated snapshot builds are targeted daily (every 24 hours) for active release channels, filtered to supported ecosystems so bundles stay compact.
- **Default offline TTL:** `604800` seconds (7 days) for bundled snapshots; teams operating strict CI policies can distribute shorter-TTL snapshots (e.g., `86400` seconds = 24 hours) without changing scanner code.
- **Staleness evaluation:** At scan time, CodeGuard compares evaluation UTC time `now` against `generated_at + ttl_seconds`. Timestamps beyond `now + 300s` (excessive future clock skew) are rejected as corrupted.

### Immutable Snapshots and SHA-256 Integrity Verification

- Published snapshot artifacts are **immutable** once tagged; corrections always issue a new `intelligence_version`.
- Each published snapshot is accompanied by a canonical SHA-256 digest (`<snapshot>.sha256` or signed release manifest).
- Before evaluating any dependency against a local bundle, `codeguard/scanners/dependency_inventory.py` enforces:
  1. **Path safety:** Rejects symlinks and non-regular files.
  2. **Bounded read:** Caps bundle size (`MAX_ADVISORY_BUNDLE_BYTES = 4 MiB`) before JSON decoding.
  3. **Digest verification:** Computes SHA-256 over raw file bytes and performs constant-time comparison (`hmac.compare_digest`) whenever an expected digest or companion `.sha256` manifest is present.
  4. **Strict schema validation:** Validates required fields, allowed ecosystems, valid severities, timestamp format, and parseable comparator ranges before matching.
- **Atomic cache updates (future updater CLI):** An explicit out-of-band update command downloads to a temporary file in the cache directory, verifies SHA-256 and schema validity, and atomically replaces the active snapshot so failed or interrupted updates never corrupt an existing cache.

---

## 6. Supported Ecosystem Matrix (v0.1)

| Ecosystem | Supported Files (v0.1) | Version Resolution | Confidence on Match |
|---|---|---|---|
| `npm` | `package-lock.json` (v2/v3 `packages` & v1/v2 `dependencies`) | Exact resolved package version | `confirmed` |
| `npm` | `package.json` (`dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`) | Range / specifier only (evaluated when package is not resolved by `package-lock.json`) | `possible` (intersecting range) or `requires_review` (unbounded/non-semver spec) |
| `Packagist` | `composer.lock` (`packages`, `packages-dev`) | Exact resolved package version | `confirmed` |
| `Packagist` | `composer.json` (`require`, `require-dev`, excluding platform entries `php`, `ext-*`, `lib-*`) | Range / constraint only (evaluated when package is not resolved by `composer.lock`) | `possible` (intersecting range) or `requires_review` (unbounded/branch spec) |
| `PyPI` | `requirements.txt` | Exact `==` pin -> exact; range specifier -> range; unpinned -> unbounded | `confirmed` (exact `==` pin), `possible` (intersecting range), `requires_review` (unpinned/non-semver) |
| `PyPI` | `pyproject.toml` (`[project].dependencies`, `[project.optional-dependencies]`) | Exact `==` pin -> exact; range specifier -> range; unpinned -> unbounded | `confirmed` (exact `==` pin), `possible` (intersecting range), `requires_review` (unpinned/non-semver) |

### Explicitly Unsupported Ecosystems and Lockfiles in v0.1

The following ecosystems and lockfile formats are **not** parsed or evaluated in v0.1:

- **Rust / Cargo:** `Cargo.toml`, `Cargo.lock`
- **Go:** `go.mod`, `go.sum`
- **Java / JVM:** `pom.xml`, `build.gradle`, `build.gradle.kts`
- **Ruby / Bundler:** `Gemfile`, `Gemfile.lock`
- **NuGet / .NET:** `packages.lock.json`
- **Alternative JS/Python lockfiles:** `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `Pipfile`, `Pipfile.lock`, `uv.lock`

**Non-negotiable honesty rule:** When CodeGuard detects any of these unsupported manifests or lockfiles in a project root, it emits a deterministic `KLY-DEP-003` (`informational`, `requires_review`) finding identifying the unscanned file(s) and ecosystem(s). Unsupported ecosystems are **never** silently treated as clean.

---

## 7. Fail-Safe Behavior and Finding Rules

CodeGuard defines three deterministic dependency rules:

| Rule ID | Condition | Severity | Confidence |
|---|---|---|---|
| `KLY-DEP-001` | Project dependency matches an advisory affected range in the local snapshot | Advisory severity (`low`/`medium`/`high`/`critical`) | `confirmed` (lockfile / exact `==` pin), `possible` (intersecting manifest range), or `requires_review` (wildcard / unpinned / non-semver spec) |
| `KLY-DEP-002` | Advisory bundle is missing, untrusted (symlink), corrupted, hash-mismatched, or stale beyond TTL; or a supported project manifest cannot be safely parsed | `low` (missing / untrusted / corrupted / hash-mismatch / parse failure) or `informational` (stale bundle beyond TTL) | `requires_review` |
| `KLY-DEP-003` | Unsupported ecosystem manifest or lockfile detected at project root | `informational` | `requires_review` |

### Failure Mode Matrix

| Failure Condition | Scanner Behavior | Claims "0 Vulnerabilities"? |
|---|---|---|
| Advisory bundle missing | Emits `KLY-DEP-002` (`low`, `requires_review`); skips advisory matching | **Never** |
| Advisory bundle is a symlink or non-regular file | Rejects path; emits `KLY-DEP-002` (`low`, `requires_review`) | **Never** |
| Advisory bundle exceeds size cap or fails JSON/schema validation | Rejects bundle; emits `KLY-DEP-002` (`low`, `requires_review`) | **Never** |
| Advisory bundle SHA-256 mismatch against expected digest / `.sha256` file | Rejects bundle; emits `KLY-DEP-002` (`low`, `requires_review`) | **Never** |
| Advisory bundle stale beyond `ttl_seconds` | Emits `KLY-DEP-002` (`informational`, `requires_review`) noting staleness, and still reports matches from the cached snapshot annotated with `advisory_bundle_stale: true` | **Never** |
| Supported manifest/lockfile is malformed, oversized, or symlinked | Does not crash or silently skip; emits `KLY-DEP-002` (`low`, `requires_review`) for the unreadable manifest | **Never** |
| Unsupported manifest/lockfile present (`Cargo.toml`, `go.mod`, etc.) | Emits `KLY-DEP-003` (`informational`, `requires_review`) listing the unscanned ecosystem | **Never** |

---

## 8. Security and Privacy Boundaries

- **Bounded reads only:** Every manifest, lockfile, and advisory bundle is checked for symlink status, root confinement (for project files), and strict byte caps (`2 MiB` per manifest/lockfile, `4 MiB` for advisory bundles) before parsing.
- **No arbitrary code execution:** Python `setup.py` files are intentionally not executed; only declarative `requirements.txt` and `pyproject.toml` (via stdlib `tomllib`) are parsed.
- **Secret redaction and privacy:** Registry URLs, index credentials, and raw file contents are never copied into findings, evidence, or metadata. Every emitted finding must pass `codeguard.core.validate_finding`.
