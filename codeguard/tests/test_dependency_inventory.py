# SPDX-License-Identifier: MPL-2.0
"""Unit tests for dependency advisory strategy bundle and manifest inventory scanner."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from codeguard.core import (
    ScanContext,
    ScannerRegistry,
    build_report,
    validate_finding,
)
from codeguard.scanners.dependency_inventory import (
    DEFAULT_ADVISORY_PATH,
    DEFAULT_REMEDIATION_PATH,
    RULE_ADVISORY_STATUS,
    RULE_UNSUPPORTED_ECOSYSTEM,
    RULE_VULNERABLE_DEP,
    collect_inventory,
    compare_versions,
    load_advisory_bundle,
    parse_version,
    scanner,
    version_matches_advisory,
)

FRESH_NOW = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
STALE_NOW = datetime(2027, 1, 15, 0, 0, 0, tzinfo=timezone.utc)
REPO_ROOT = Path(__file__).resolve().parents[2]


def _scan(
    root: Path,
    *,
    advisory_path: Path | None = None,
    expected_sha256: str | None = None,
    now: datetime = FRESH_NOW,
) -> list[dict[str, object]]:
    registry = ScannerRegistry()
    registry.register(scanner(
        advisory_path=advisory_path,
        expected_sha256=expected_sha256,
        now=now,
    ))
    context = ScanContext(root=root, git_root=None)
    findings = registry.collect(context)
    for finding in findings:
        validate_finding(finding)
    return findings


class IntelligenceBundleTests(unittest.TestCase):
    def test_default_advisory_bundle_valid_and_attributed(self) -> None:
        result = load_advisory_bundle(DEFAULT_ADVISORY_PATH, now=FRESH_NOW)
        self.assertEqual(result.status, "ok")
        self.assertIsNotNone(result.intelligence_version)
        self.assertIsNotNone(result.sha256)
        ecosystems = {adv.ecosystem for adv in result.advisories}
        self.assertEqual(ecosystems, {"npm", "Packagist", "PyPI"})

        raw = json.loads(DEFAULT_ADVISORY_PATH.read_text(encoding="utf-8"))
        self.assertEqual(raw["license"], "CC-BY-4.0")
        self.assertIn("CC-BY-4.0", raw["attribution"])
        source_names = {src["name"] for src in raw["sources"]}
        self.assertTrue(any("OSV" in name for name in source_names))
        self.assertTrue(any("GitHub Advisory Database" in name for name in source_names))

    def test_schema_classifications_and_remediation_files_parse(self) -> None:
        schema = json.loads(
            (REPO_ROOT / "intelligence" / "advisories" / "schema.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            set(schema["required"]),
            {
                "schema_version",
                "intelligence_version",
                "generated_at",
                "ttl_seconds",
                "license",
                "sources",
                "advisories",
            },
        )
        categories = json.loads(
            (REPO_ROOT / "intelligence" / "classifications" / "categories.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertIn("dependency-vulnerability", categories["categories"])
        self.assertIn("advisory-intelligence-status", categories["categories"])
        self.assertIn("unsupported-dependency-ecosystem", categories["categories"])

        guidance = json.loads(DEFAULT_REMEDIATION_PATH.read_text(encoding="utf-8"))
        self.assertEqual(set(guidance["ecosystems"]), {"npm", "Packagist", "PyPI"})


class VersionComparisonTests(unittest.TestCase):
    def test_semver_ordering_and_prereleases(self) -> None:
        ordered = [
            "1.2.3-dev.1",
            "1.2.3-alpha.1",
            "1.2.3-alpha.2",
            "1.2.3-beta.1",
            "1.2.3-rc.1",
            "1.2.3",
            "1.2.3.post1",
            "1.2.4",
            "1.10.0",
        ]
        parsed = [parse_version(v) for v in ordered]
        self.assertTrue(all(item is not None for item in parsed))
        for left, right in zip(parsed, parsed[1:]):
            self.assertEqual(compare_versions(left, right), -1)
            self.assertEqual(compare_versions(right, left), 1)
        self.assertEqual(compare_versions(parse_version("v1.2"), parse_version("1.2.0")), 0)

    def test_exact_and_range_advisory_matching(self) -> None:
        # Exact lockfile version matches -> confirmed
        self.assertEqual(
            version_matches_advisory(
                "4.17.20", is_exact=True, affected_ranges=["<4.17.21"], ecosystem="npm"
            ),
            (True, "confirmed"),
        )
        self.assertEqual(
            version_matches_advisory(
                "4.17.21", is_exact=True, affected_ranges=["<4.17.21"], ecosystem="npm"
            ),
            (False, "none"),
        )
        # Multi-branch exact checks (<1.26.18 or >=2.0.0, <2.0.7)
        self.assertEqual(
            version_matches_advisory(
                "1.26.17",
                is_exact=True,
                affected_ranges=["<1.26.18", ">=2.0.0, <2.0.7"],
                ecosystem="PyPI",
            ),
            (True, "confirmed"),
        )
        self.assertEqual(
            version_matches_advisory(
                "1.26.18",
                is_exact=True,
                affected_ranges=["<1.26.18", ">=2.0.0, <2.0.7"],
                ecosystem="PyPI",
            ),
            (False, "none"),
        )
        self.assertEqual(
            version_matches_advisory(
                "2.0.6",
                is_exact=True,
                affected_ranges=["<1.26.18", ">=2.0.0, <2.0.7"],
                ecosystem="PyPI",
            ),
            (True, "confirmed"),
        )
        # Operators <=, ==, !=
        self.assertEqual(
            version_matches_advisory(
                "2.0.0",
                is_exact=True,
                affected_ranges=[">=2.0.0, <=2.0.5, !=2.0.3"],
                ecosystem="npm",
            ),
            (True, "confirmed"),
        )
        self.assertEqual(
            version_matches_advisory(
                "2.0.3",
                is_exact=True,
                affected_ranges=[">=2.0.0, <=2.0.5, !=2.0.3"],
                ecosystem="npm",
            ),
            (False, "none"),
        )
        self.assertEqual(
            version_matches_advisory(
                "2.0.3", is_exact=True, affected_ranges=["==2.0.3"], ecosystem="npm"
            ),
            (True, "confirmed"),
        )
        # Range-only manifest specs -> possible vs none vs requires_review
        self.assertEqual(
            version_matches_advisory(
                "^4.17.0", is_exact=False, affected_ranges=["<4.17.21"], ecosystem="npm"
            ),
            (True, "possible"),
        )
        self.assertEqual(
            version_matches_advisory(
                "^4.17.21", is_exact=False, affected_ranges=["<4.17.21"], ecosystem="npm"
            ),
            (False, "none"),
        )
        self.assertEqual(
            version_matches_advisory(
                "*", is_exact=False, affected_ranges=["<4.17.21"], ecosystem="npm"
            ),
            (True, "requires_review"),
        )
        self.assertEqual(
            version_matches_advisory(
                "~=3.1.0", is_exact=False, affected_ranges=["<3.1.3"], ecosystem="PyPI"
            ),
            (True, "possible"),
        )
        self.assertEqual(
            version_matches_advisory(
                "~=3.1.3", is_exact=False, affected_ranges=["<3.1.3"], ecosystem="PyPI"
            ),
            (False, "none"),
        )


class EcosystemScannerTests(unittest.TestCase):
    def test_npm_package_lock_v3_confirmed_and_v1_supported(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            lock_v3 = {
                "name": "demo-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "demo-app", "version": "1.0.0"},
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/express": {"version": "4.19.2"},
                    "node_modules/foo/node_modules/semver": {"version": "7.5.1"},
                },
            }
            (root / "package-lock.json").write_text(json.dumps(lock_v3), encoding="utf-8")

            findings = _scan(root)
            self.assertEqual(len(findings), 2)
            by_pkg = {f["metadata"]["package"]: f for f in findings}
            self.assertEqual(set(by_pkg), {"lodash", "semver"})
            self.assertEqual(by_pkg["lodash"]["rule_id"], RULE_VULNERABLE_DEP)
            self.assertEqual(by_pkg["lodash"]["confidence"], "confirmed")
            self.assertEqual(by_pkg["lodash"]["severity"], "high")
            self.assertEqual(by_pkg["lodash"]["location"], {"path": "package-lock.json"})
            self.assertEqual(by_pkg["semver"]["confidence"], "confirmed")
            self.assertEqual(by_pkg["semver"]["metadata"]["advisory_id"], "GHSA-c2qf-rxjj-qqgw")

            # Also verify v1 dependencies tree format.
            lock_v1 = {
                "name": "legacy-app",
                "lockfileVersion": 1,
                "dependencies": {
                    "express": {
                        "version": "4.18.2",
                        "dependencies": {
                            "lodash": {"version": "4.17.15"},
                        },
                    }
                },
            }
            (root / "package-lock.json").write_text(json.dumps(lock_v1), encoding="utf-8")
            v1_findings = _scan(root)
            self.assertEqual(
                {f["metadata"]["package"] for f in v1_findings}, {"express", "lodash"}
            )
            self.assertTrue(all(f["confidence"] == "confirmed" for f in v1_findings))

    def test_npm_package_json_range_and_lockfile_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            pkg_json = {
                "name": "range-app",
                "dependencies": {
                    "lodash": "^4.17.0",
                    "express": "^4.19.2",
                    "semver": "latest",
                },
            }
            (root / "package.json").write_text(json.dumps(pkg_json, indent=2), encoding="utf-8")

            findings = _scan(root)
            by_pkg = {f["metadata"]["package"]: f for f in findings}
            self.assertEqual(set(by_pkg), {"lodash", "semver"})
            self.assertEqual(by_pkg["lodash"]["confidence"], "possible")
            self.assertEqual(by_pkg["semver"]["confidence"], "requires_review")
            self.assertIsInstance(by_pkg["lodash"]["location"]["line"], int)

            # Adding a lockfile resolving lodash & semver to patched versions clears them.
            lock_v3 = {
                "name": "range-app",
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "range-app"},
                    "node_modules/lodash": {"version": "4.17.21"},
                    "node_modules/express": {"version": "4.19.2"},
                    "node_modules/semver": {"version": "7.5.4"},
                },
            }
            (root / "package-lock.json").write_text(json.dumps(lock_v3), encoding="utf-8")
            self.assertEqual(_scan(root), [])

    def test_npm_credentialed_url_spec_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            pkg_json = {
                "dependencies": {
                    "lodash": "git+https://user:supersecret@example.invalid/lodash.git",
                }
            }
            (root / "package.json").write_text(json.dumps(pkg_json), encoding="utf-8")
            findings = _scan(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["confidence"], "requires_review")
            serialized = json.dumps(findings)
            self.assertNotIn("supersecret", serialized)
            self.assertNotIn("example.invalid", serialized)

    def test_composer_json_and_lock(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            composer_json = {
                "require": {
                    "php": "^8.2",
                    "ext-json": "*",
                    "guzzlehttp/guzzle": "^7.0",
                    "twig/twig": "^3.4.3",
                }
            }
            (root / "composer.json").write_text(
                json.dumps(composer_json, indent=2), encoding="utf-8"
            )
            manifest_findings = _scan(root)
            # guzzlehttp/guzzle has 2 advisories in the bundle; twig/twig ^3.4.3 is patched.
            self.assertEqual(len(manifest_findings), 2)
            self.assertTrue(all(f["confidence"] == "possible" for f in manifest_findings))
            self.assertTrue(
                all(f["metadata"]["ecosystem"] == "Packagist" for f in manifest_findings)
            )

            # Now add composer.lock pinning guzzle 7.4.4 (vulnerable) and twig 3.4.2 (vulnerable).
            composer_lock = {
                "packages": [
                    {"name": "guzzlehttp/guzzle", "version": "v7.4.4"},
                    {"name": "twig/twig", "version": "v3.4.2"},
                ],
                "packages-dev": [],
            }
            (root / "composer.lock").write_text(json.dumps(composer_lock), encoding="utf-8")
            lock_findings = _scan(root)
            self.assertEqual(len(lock_findings), 3)
            self.assertTrue(all(f["confidence"] == "confirmed" for f in lock_findings))
            self.assertEqual(
                {f["metadata"]["package"] for f in lock_findings},
                {"guzzlehttp/guzzle", "twig/twig"},
            )

    def test_pypi_requirements_txt_and_pyproject_toml(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "requirements.txt").write_text(
                "\n".join([
                    "# Python dependencies",
                    "--index-url https://pypi.org/simple",
                    "requests[socks]==2.30.0 ; python_version >= '3.11'",
                    "Jinja2>=3.0.0,<3.2.0",
                    "urllib3",
                ]) + "\n",
                encoding="utf-8",
            )
            findings = _scan(root)
            by_pkg = {f["metadata"]["normalized_package"]: f for f in findings}
            self.assertEqual(set(by_pkg), {"requests", "jinja2", "urllib3"})
            self.assertEqual(by_pkg["requests"]["confidence"], "confirmed")
            self.assertEqual(by_pkg["requests"]["location"], {"path": "requirements.txt", "line": 3})
            self.assertEqual(by_pkg["jinja2"]["confidence"], "possible")
            self.assertEqual(by_pkg["jinja2"]["location"], {"path": "requirements.txt", "line": 4})
            self.assertEqual(by_pkg["urllib3"]["confidence"], "requires_review")
            self.assertEqual(by_pkg["urllib3"]["location"], {"path": "requirements.txt", "line": 5})

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "pyproject.toml").write_text(
                """
[project]
name = "sample-py"
version = "0.1.0"
dependencies = [
    "requests>=2.25.0,<3.0.0",
    "jinja2==3.1.3",
]

[project.optional-dependencies]
dev = ["urllib3==2.0.6"]
""".strip() + "\n",
                encoding="utf-8",
            )
            findings = _scan(root)
            by_pkg = {f["metadata"]["normalized_package"]: f for f in findings}
            self.assertEqual(set(by_pkg), {"requests", "urllib3"})
            self.assertEqual(by_pkg["requests"]["confidence"], "possible")
            self.assertEqual(by_pkg["urllib3"]["confidence"], "confirmed")


class FailSafeAndCoverageTests(unittest.TestCase):
    def test_missing_advisory_bundle_emits_fail_safe_finding(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "package.json").write_text(
                json.dumps({"dependencies": {"lodash": "^4.17.0"}}), encoding="utf-8"
            )
            missing_path = root / "nonexistent-advisories.json"
            findings = _scan(root, advisory_path=missing_path)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["rule_id"], RULE_ADVISORY_STATUS)
            self.assertEqual(findings[0]["severity"], "low")
            self.assertEqual(findings[0]["confidence"], "requires_review")
            self.assertEqual(findings[0]["metadata"]["advisory_status"], "missing")

    def test_corrupted_advisory_bundle_emits_fail_safe_finding(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            bad_bundle = root / "bad.json"
            bad_bundle.write_text("{not-json", encoding="utf-8")
            findings = _scan(root, advisory_path=bad_bundle)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["rule_id"], RULE_ADVISORY_STATUS)
            self.assertEqual(findings[0]["metadata"]["advisory_status"], "corrupted")

            # Valid JSON but missing required fields also fails closed.
            bad_bundle.write_text(json.dumps({"schema_version": "0.1.0"}), encoding="utf-8")
            findings = _scan(root, advisory_path=bad_bundle)
            self.assertEqual(findings[0]["metadata"]["advisory_status"], "corrupted")

    def test_sha256_verification_pass_and_mismatch(self) -> None:
        raw_bytes = DEFAULT_ADVISORY_PATH.read_bytes()
        good_digest = hashlib.sha256(raw_bytes).hexdigest()
        bad_digest = "0" * 64

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "requirements.txt").write_text("requests==2.30.0\n", encoding="utf-8")

            ok_findings = _scan(root, expected_sha256=good_digest)
            self.assertEqual(len(ok_findings), 1)
            self.assertEqual(ok_findings[0]["rule_id"], RULE_VULNERABLE_DEP)

            bad_findings = _scan(root, expected_sha256=bad_digest)
            self.assertEqual(len(bad_findings), 1)
            self.assertEqual(bad_findings[0]["rule_id"], RULE_ADVISORY_STATUS)
            self.assertEqual(bad_findings[0]["metadata"]["advisory_status"], "hash_mismatch")

            # Companion .sha256 file mismatch also fails closed.
            copied_bundle = root / "bundle.json"
            copied_bundle.write_bytes(raw_bytes)
            (root / "bundle.json.sha256").write_text(f"{bad_digest}  bundle.json\n", encoding="utf-8")
            companion_findings = _scan(root, advisory_path=copied_bundle)
            self.assertEqual(len(companion_findings), 1)
            self.assertEqual(companion_findings[0]["metadata"]["advisory_status"], "hash_mismatch")

    def test_stale_advisory_bundle_emits_staleness_and_preserves_matches(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "requirements.txt").write_text("requests==2.30.0\n", encoding="utf-8")

            findings = _scan(root, now=STALE_NOW)
            rule_ids = {f["rule_id"] for f in findings}
            self.assertEqual(rule_ids, {RULE_ADVISORY_STATUS, RULE_VULNERABLE_DEP})

            status = next(f for f in findings if f["rule_id"] == RULE_ADVISORY_STATUS)
            self.assertEqual(status["severity"], "informational")
            self.assertEqual(status["confidence"], "requires_review")
            self.assertEqual(status["metadata"]["advisory_status"], "stale")

            vuln = next(f for f in findings if f["rule_id"] == RULE_VULNERABLE_DEP)
            self.assertTrue(vuln["metadata"]["advisory_bundle_stale"])

    def test_unsupported_ecosystem_manifests_never_silently_clean(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "Cargo.toml").write_text('[package]\nname = "demo"\n', encoding="utf-8")
            (root / "go.mod").write_text("module example.invalid/demo\n", encoding="utf-8")
            (root / "yarn.lock").write_text("# yarn lockfile v1\n", encoding="utf-8")

            inv = collect_inventory(root)
            self.assertEqual(
                {m.path for m in inv.unsupported_manifests},
                {"Cargo.toml", "go.mod", "yarn.lock"},
            )

            findings = _scan(root)
            self.assertEqual(len(findings), 3)
            self.assertTrue(all(f["rule_id"] == RULE_UNSUPPORTED_ECOSYSTEM for f in findings))
            self.assertTrue(all(f["severity"] == "informational" for f in findings))
            self.assertTrue(all(f["confidence"] == "requires_review" for f in findings))

    def test_malformed_and_oversized_project_manifest_fails_safely(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "package.json").write_text("{broken json", encoding="utf-8")
            findings = _scan(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["rule_id"], RULE_ADVISORY_STATUS)
            self.assertEqual(findings[0]["location"], {"path": "package.json"})
            self.assertEqual(findings[0]["metadata"]["advisory_status"], "manifest_parse_error")

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "requirements.txt").write_text("requests==2.30.0\n", encoding="utf-8")
            with mock.patch("codeguard.scanners.dependency_inventory.MAX_MANIFEST_BYTES", 8):
                findings = _scan(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["rule_id"], RULE_ADVISORY_STATUS)
            self.assertEqual(findings[0]["location"], {"path": "requirements.txt"})

    def test_deterministic_report_and_registry_integration(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "package-lock.json").write_text(
                json.dumps({
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "demo"},
                        "node_modules/lodash": {"version": "4.17.20"},
                    },
                }),
                encoding="utf-8",
            )
            (root / "pom.xml").write_text("<project></project>\n", encoding="utf-8")

            reg1 = ScannerRegistry()
            reg1.register(scanner(now=FRESH_NOW))
            rep1 = build_report("scan", ScanContext(root=root, git_root=None), reg1)

            reg2 = ScannerRegistry()
            reg2.register(scanner(now=FRESH_NOW))
            rep2 = build_report("scan", ScanContext(root=root, git_root=None), reg2)

            self.assertEqual(
                json.dumps(rep1, sort_keys=True),
                json.dumps(rep2, sort_keys=True),
            )
            self.assertEqual(rep1["scanners"], ["dependency-inventory"])
            self.assertEqual(rep1["finding_count"], 2)


if __name__ == "__main__":
    unittest.main()
