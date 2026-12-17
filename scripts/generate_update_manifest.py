#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Generate and validate the static HTTPS update manifest for Klyvex Security.

Reads authoritative package versions from runtime/node/package.json,
composer.json, pyproject.toml, and intelligence/advisories/index.json to emit
updates/manifest.json (hosted via GitHub Releases latest/download/manifest.json).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST_PATH = ROOT / "updates" / "manifest.json"
DEFAULT_ENDPOINT = (
    "https://github.com/Klyvex-Studios/klyvexsecurity/releases/latest/download/manifest.json"
)
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$")


def _load_json(path: Path) -> dict[str, object]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must be a JSON object")
    return data


def build_manifest(root: Path = ROOT, *, release_tag: str | None = None) -> dict[str, object]:
    node_pkg = _load_json(root / "runtime" / "node" / "package.json")
    php_pkg = _load_json(root / "composer.json")
    py_pkg = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    advisory_path = root / "intelligence" / "advisories" / "index.json"
    advisory_bytes = advisory_path.read_bytes().replace(b"\r\n", b"\n")
    advisory_data = json.loads(advisory_bytes.decode("utf-8"))
    advisory_sha256 = hashlib.sha256(advisory_bytes).hexdigest()

    npm_name = str(node_pkg["name"])
    npm_version = str(node_pkg["version"])
    if not SEMVER_RE.fullmatch(npm_version):
        raise ValueError(f"Invalid npm SemVer version: {npm_version!r}")

    composer_name = str(php_pkg["name"])
    composer_version = str(php_pkg.get("version") or npm_version)
    if not SEMVER_RE.fullmatch(composer_version):
        raise ValueError(f"Invalid Composer SemVer version: {composer_version!r}")
    if composer_version != npm_version:
        raise ValueError(
            f"Version mismatch between npm ({npm_version}) and Composer ({composer_version})"
        )

    py_project = py_pkg.get("project") or {}
    py_name = str(py_project["name"])
    py_version = str(py_project["version"])

    tag = release_tag or f"v{npm_version}"
    if not re.fullmatch(r"^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$", tag):
        raise ValueError(f"Invalid release tag: {tag!r}")
    if tag != f"v{npm_version}":
        raise ValueError(f"Release tag {tag} does not match package version {npm_version}")

    generated_at = str(advisory_data.get("generated_at") or "2026-12-17T00:00:00Z")

    return {
        "schema_version": "0.1.0",
        "generated_at": generated_at,
        "release_tag": tag,
        "endpoint": DEFAULT_ENDPOINT,
        "release_notes_url": f"https://github.com/Klyvex-Studios/klyvexsecurity/releases/tag/{tag}",
        "packages": {
            "npm": {
                "name": npm_name,
                "version": npm_version,
                "min_runtime": str((node_pkg.get("engines") or {}).get("node", ">=20.0.0")),
                "registry_url": f"https://registry.npmjs.org/{npm_name}/latest",
                "install_command": f"npm install {npm_name}",
                "update_command": f"npm install {npm_name}@latest",
            },
            "composer": {
                "name": composer_name,
                "version": composer_version,
                "min_runtime": str((php_pkg.get("require") or {}).get("php", ">=8.1")),
                "registry_url": f"https://repo.packagist.org/p2/{composer_name}.json",
                "install_command": f"composer require {composer_name}",
                "update_command": f"composer update {composer_name}",
            },
            "pypi": {
                "name": py_name,
                "version": py_version,
                "min_runtime": str(py_project.get("requires-python", ">=3.11")),
                "registry_url": f"https://pypi.org/pypi/{py_name}/json",
                "install_command": f"pip install {py_name}",
                "update_command": f"pip install --upgrade {py_name}",
            },
        },
        "intelligence": {
            "version": str(advisory_data["intelligence_version"]),
            "sha256": advisory_sha256,
            "advisory_count": len(advisory_data.get("advisories") or []),
            "ttl_seconds": int(advisory_data["ttl_seconds"]),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify updates/manifest.json.")
    parser.add_argument("--check", action="store_true", help="Verify updates/manifest.json is up to date.")
    parser.add_argument("--tag", default=None, help="Expected release tag (e.g. v0.1.0).")
    parser.add_argument("--output", default=str(MANIFEST_PATH), help="Output manifest path.")
    args = parser.parse_args(argv)

    manifest = build_manifest(ROOT, release_tag=args.tag)
    rendered = json.dumps(manifest, indent=2, sort_keys=False) + "\n"
    out_path = Path(args.output)

    if args.check:
        if not out_path.is_file():
            print(f"Missing update manifest: {out_path}", file=sys.stderr)
            return 1
        current = out_path.read_text(encoding="utf-8")
        if current != rendered:
            print(
                f"Update manifest {out_path} is out of sync; run scripts/generate_update_manifest.py.",
                file=sys.stderr,
            )
            return 1
        print(f"Update manifest verified: {out_path} ({manifest['release_tag']})")
        return 0

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered, encoding="utf-8")
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    print(f"Wrote {out_path} ({manifest['release_tag']}, sha256={digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
