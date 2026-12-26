# Klyvex Shield Release & Publishing Process

This document defines the reproducible, integrity-verified release procedure for **Klyvex Shield** (`codeguard`, `runtime/php`, `runtime/node`, and `intelligence` advisory snapshots). Official documentation and homepage: <https://security.klyvex-studios.tech>.

## 1. Versioning Policy

Klyvex Shield uses independent versioning across its artifacts so security intelligence can ship faster than core code:

| Artifact | Versioning Scheme | Source of Truth |
| --- | --- | --- |
| Core repository & packages (`klyvex-codeguard`, `klyvex-studios/klyvex-security`, `klyvex-security`) | **SemVer** (`v0.1.0`, `v0.1.1`, ...) | `pyproject.toml`, `composer.json`, `runtime/php/composer.json`, `runtime/node/package.json`, Git tags (`vX.Y.Z`) |
| Shared JSON Schemas (`specification/`) | **SemVer** (`0.1.0`) | `schema_version` across `specification/*.schema.json` |
| Static & Runtime Detection Rules | **SemVer** (`0.1.0`, `0.1.1-tuned`) | Per-rule `version` / `rule_version` metadata |
| Offline Dependency Advisory Snapshots (`intelligence/advisories/`) | **CalVer** (`YYYY.MM.DD.N`) | `intelligence_version` inside `intelligence/advisories/index.json` |

---

## 2. Pre-Release Verification Checklist

Before cutting any release tag (`vX.Y.Z`), verify all gates on a clean checkout of `main`:

1. **All CI checks green on exact release commit:** Semgrep SAST, multi-language quality (`scripts/comprehensive_quality.py`), Zizmor workflow security lint, and PHP/Node parity tests.
2. **Version alignment:** Confirm version strings match across `pyproject.toml` (remove `.dev0` for stable tags), `composer.json`, `runtime/php/composer.json`, `runtime/node/package.json`, `updates/manifest.json` (`python -B scripts/generate_update_manifest.py --check`), and release notes, and verify homepage URLs point to `https://security.klyvex-studios.tech`.
3. **Zero third-party runtime dependencies:** Re-verify `pyproject.toml`, `composer.json`, `runtime/php/composer.json`, and `runtime/node/package.json` declare zero production runtime dependencies.
4. **SPDX & license hygiene:** Run `python -B -m unittest tests/test_release_readiness.py -v` and confirm `LICENSE` (MPL-2.0) and `intelligence/README.md` (CC-BY-4.0 attribution) are intact.
5. **Advisory snapshot freshness:** Confirm `intelligence/advisories/index.json` passes schema validation and has a matching `.sha256` digest.
6. **Secret & artifact hygiene:** Run `klyvex scan --project . --format json` and confirm zero tracked secrets, `.env` files, or build artifacts exist in `git status`.
7. **Human / field validation sign-off:** Confirm independent maintainer review and authorized field validation criteria for the release milestone have been recorded.

---

## 3. Signed Git Tags (GPG or SSH)

Every official release tag **must** be an annotated, cryptographically signed tag created by an authorized maintainer whose signing key is registered on GitHub.

### Option A: GPG-Signed Tag

```bash
git config --local user.signingkey <GPG_KEY_ID>
git tag -s v0.1.0 -m "Klyvex Shield v0.1.0"
git tag -v v0.1.0
git push origin v0.1.0
```

### Option B: SSH-Signed Tag (Git `>= 2.34`)

```bash
git config --local gpg.format ssh
git config --local user.signingkey ~/.ssh/klyvex_release_ed25519.pub
git tag -s v0.1.0 -m "Klyvex Shield v0.1.0"
git tag -v v0.1.0
git push origin v0.1.0
```

Unsigned lightweight tags are prohibited for official releases.

---

## 4. Artifact Builds & SHA-256 Checksum Manifest

Build clean distributions from the signed tag checkout (never from a dirty working tree):

```bash
# Python sdist & wheel (CodeGuard CLI)
python -m build --sdist --wheel --outdir dist/

# Node.js tarball (klyvex-security)
npm pack ./runtime/node --pack-destination dist/

# Offline intelligence snapshot copy
cp intelligence/advisories/index.json dist/klyvex-advisories-v0.1.0.json
```

Generate a canonical SHA-256 checksum manifest (`SHA256SUMS.txt`) and detach-sign it before attaching assets to the GitHub Release:

```bash
# Linux / macOS
(cd dist && sha256sum *.whl *.tar.gz *.tgz *.json > SHA256SUMS.txt)

# Cross-platform Python equivalent
python -B -c "
import hashlib
from pathlib import Path
dist = Path('dist')
lines = []
for p in sorted(dist.iterdir()):
    if p.is_file() and p.name != 'SHA256SUMS.txt':
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        lines.append(f'{digest}  {p.name}')
(dist / 'SHA256SUMS.txt').write_text('\n'.join(lines) + '\n', encoding='utf-8')
"

# Optional GPG detached signature over the checksum manifest
gpg --armor --detach-sign dist/SHA256SUMS.txt
```

Consumers verify downloaded release assets via `sha256sum -c SHA256SUMS.txt` (or `Get-FileHash -Algorithm SHA256` on Windows PowerShell).

---

## 5. Provenance & OIDC Publishing Steps

All registry publishing workflows must use **Trusted Publishing (GitHub Actions OIDC)** with environment protection rules (`release` environment requiring maintainer approval) instead of long-lived static API tokens whenever supported by the registry.

### 5.1 PyPI (`klyvex-codeguard`)

- Configure a PyPI **Trusted Publisher** bound to repository `Klyvex-Studios/klyvexsecurity`, the dedicated release workflow filename, and protected GitHub environment `release`.
- Publish exclusively from a tag-triggered workflow with `permissions: id-token: write, contents: read` using SHA-pinned `pypa/gh-action-pypi-publish`.
- Verify PyPI displays the **Sigstore / PEP 740 attestation** badge and compare uploaded `.whl`/`.tar.gz` SHA-256 digests against `SHA256SUMS.txt`.

### 5.2 npm (`klyvex-security`)

- Publish from the protected `release` workflow with `permissions: id-token: write, contents: read` and npm provenance enabled (`npm publish --provenance --access public` inside `runtime/node/`).
- Prefer npm Trusted Publishing (OIDC) or granular short-lived publish automation tokens bound to `klyvex-security` with 2FA enforcement.
- Verify provenance via `npm audit signatures` after publication.

### 5.3 Packagist (`klyvex-studios/klyvex-security`)

- Packagist tracks signed Git tags directly from GitHub (`runtime/php/` split tag or dedicated mirror repository when packaged separately from the monorepo, because Composer resolves `composer.json` at repository root).
- Configure the GitHub-to-Packagist webhook for automatic tag sync on signed `vX.Y.Z` releases and verify `composer.json` metadata (`name`, `license: MPL-2.0`, `php >= 8.1`, PSR-4 `Klyvex\\Shield\\`) before tagging.

### 5.4 GitHub Release

- Create a GitHub Release bound to the signed `vX.Y.Z` tag.
- Attach `dist/*`, `SHA256SUMS.txt`, and `SHA256SUMS.txt.asc` (when GPG-signed), plus GitHub Artifact Attestations (`actions/attest-build-provenance` pinned by SHA) when the automated release workflow is enabled.
- Clearly document default-on vs. experimental rules and any breaking schema or rule-version changes in release notes.

---

## 6. Independent Intelligence Snapshot Update Cadence

Offline dependency advisory bundles (`intelligence/advisories/index.json`) update independently of CLI releases:

1. **Cadence:** Targeted **daily (24 h)** automated compilation for active release channels from OSV (`CC-BY-4.0`) and GHSA (`CC-BY-4.0`), filtered to v0.1 supported ecosystems (`npm`, `Packagist`, `PyPI`) so snapshots remain compact (`< 4 MiB` hard cap).
2. **Immutability:** Every snapshot gets a new CalVer `intelligence_version` (`YYYY.MM.DD.N`) and immutable companion `<snapshot>.sha256` file. Published snapshots are never mutated in place.
3. **Validation Gate:** Before publishing an advisory snapshot, validate against `intelligence/advisories/schema.json`, confirm `license == "CC-BY-4.0"` and upstream `sources` attribution, verify comparator range parsing, and run `tests/test_dependency_inventory.py`.
4. **TTL & Fail-Safe Policy:** Default bundled TTL is `604800` seconds (7 days); strict CI deployments may pin shorter-TTL snapshots (e.g., `86400` seconds). CodeGuard always emits `KLY-DEP-002` when a snapshot is missing, symlinked, corrupted, hash-mismatched, or expired.

---

## 7. Post-Release Verification

After publishing a release:

1. Install `klyvex-codeguard` in a clean virtual environment and run `klyvex scan --project . --format json`.
2. Install `klyvex-security` in a clean Node `>= 20` directory and verify `require('klyvex-security')` and `require('klyvex-security/express')` load with zero dependencies.
3. Install `klyvex-studios/klyvex-security` in a clean PHP `>= 8.1` directory and verify PSR-4 autoloading and `ShieldRuntime` smoke test.
4. Confirm `SHA256SUMS.txt` matches every published artifact byte-for-byte.
5. Publish any coordinated security advisories (if the release includes security fixes) per [`SECURITY.md`](../SECURITY.md).
