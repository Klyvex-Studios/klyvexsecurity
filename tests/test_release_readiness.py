# SPDX-License-Identifier: MPL-2.0
"""Release-readiness, governance, licensing, and SPDX header verification tests."""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ReleaseReadinessTests(unittest.TestCase):
    def test_canonical_mpl2_license_present(self) -> None:
        license_file = ROOT / "LICENSE"
        self.assertTrue(license_file.is_file(), "Root LICENSE file must exist.")
        text = license_file.read_text(encoding="utf-8")
        self.assertIn("Mozilla Public License Version 2.0", text)
        self.assertIn("Exhibit A - Source Code Form License Notice", text)

    def test_governance_and_release_docs_exist(self) -> None:
        required_files = [
            "README.md",
            "CONTRIBUTING.md",
            "SECURITY.md",
            "docs/V0_1_RELEASE_READINESS.md",
            "docs/RELEASE_PROCESS.md",
            "docs/ROADMAP.md",
            "docs/VALIDATION_AND_FP_REPORT.md",
            "docs/PHP_NODE_PARITY_REPORT.md",
            ".github/PULL_REQUEST_TEMPLATE.md",
            ".github/ISSUE_TEMPLATE/config.yml",
            ".github/ISSUE_TEMPLATE/bug_report.yml",
            ".github/ISSUE_TEMPLATE/feature_request.yml",
            ".github/ISSUE_TEMPLATE/security_rule_proposal.yml",
            ".github/ISSUE_TEMPLATE/false_positive_report.yml",
            ".github/workflows/auto-label.yml",
            ".github/scripts/auto-label.cjs",
            ".github/scripts/auto-label.test.cjs",
        ]
        for rel in required_files:
            path = ROOT / rel
            self.assertTrue(path.is_file(), f"Missing required release artifact: {rel}")
            self.assertGreater(path.stat().st_size, 0, f"Release artifact is empty: {rel}")

    def test_security_policy_has_supported_versions_and_private_reporting(self) -> None:
        text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("0.1.x", text)
        self.assertIn("security/advisories/new", text)
        self.assertIn("Do not open a public GitHub issue", text)

    def test_issue_template_config_disables_blank_issues_and_redirects_security(self) -> None:
        text = (ROOT / ".github/ISSUE_TEMPLATE/config.yml").read_text(encoding="utf-8")
        self.assertIn("blank_issues_enabled: false", text)
        self.assertIn("security/advisories/new", text)

    def test_auto_label_workflow_is_pinned_and_least_privilege(self) -> None:
        text = (ROOT / ".github/workflows/auto-label.yml").read_text(encoding="utf-8")
        # Top-level permissions must be read-only.
        self.assertRegex(text, r"(?m)^permissions:\s*\n\s+contents:\s*read\b")
        # All uses: references must be pinned to 40-char commit SHAs.
        uses_lines = re.findall(r"uses:\s*([^\s#]+)", text)
        self.assertGreaterEqual(len(uses_lines), 3)
        for ref in uses_lines:
            self.assertRegex(
                ref,
                r"^[^@]+@[0-9a-f]{40}$",
                f"Workflow action must be pinned by 40-char SHA: {ref}",
            )
        # Never interpolate untrusted issue/PR text into shell steps.
        self.assertNotIn("github.event.issue.title", text)
        self.assertNotIn("github.event.issue.body", text)
        self.assertNotIn("github.event.pull_request.title", text)
        self.assertNotIn("github.event.pull_request.body", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn("ref: ${{ github.event.repository.default_branch }}", text)
        self.assertIn("cancel-in-progress: true", text)

    def test_core_source_files_have_mpl2_spdx_headers(self) -> None:
        core_sources: list[Path] = []
        core_sources.extend(sorted((ROOT / "codeguard").glob("*.py")))
        core_sources.extend(sorted((ROOT / "codeguard/scanners").glob("*.py")))
        core_sources.extend(sorted((ROOT / "scripts").glob("*.py")))
        core_sources.append(ROOT / "runtime/php/autoload.php")
        core_sources.extend(sorted((ROOT / "runtime/php/src").rglob("*.php")))
        core_sources.extend(sorted((ROOT / "runtime/node/src").rglob("*.js")))
        core_sources.append(ROOT / ".github/scripts/auto-label.cjs")

        self.assertGreater(len(core_sources), 40)
        missing: list[str] = []
        for path in core_sources:
            head = path.read_text(encoding="utf-8").splitlines()[:6]
            if not any("SPDX-License-Identifier: MPL-2.0" in line for line in head):
                missing.append(str(path.relative_to(ROOT)))
        self.assertEqual(missing, [], f"Core source files missing MPL-2.0 SPDX header: {missing}")

    def test_zero_third_party_runtime_dependencies(self) -> None:
        with (ROOT / "pyproject.toml").open("rb") as fh:
            py_manifest = tomllib.load(fh)
        self.assertEqual(py_manifest["project"]["dependencies"], [])
        self.assertEqual(py_manifest["project"]["license"], {"text": "MPL-2.0"})

        php_manifest = json.loads((ROOT / "runtime/php/composer.json").read_text(encoding="utf-8"))
        self.assertEqual(php_manifest["license"], "MPL-2.0")
        self.assertEqual(list(php_manifest["require"].keys()), ["php"])

        node_manifest = json.loads((ROOT / "runtime/node/package.json").read_text(encoding="utf-8"))
        self.assertEqual(node_manifest["license"], "MPL-2.0")
        self.assertEqual(node_manifest.get("dependencies", {}), {})
        self.assertEqual(node_manifest.get("devDependencies", {}), {})

    def test_packaged_intelligence_matches_canonical_bundle(self) -> None:
        canonical = ROOT / "intelligence"
        packaged = ROOT / "codeguard" / "_intelligence"
        self.assertTrue(packaged.is_dir(), "codeguard/_intelligence must exist for wheel packaging.")
        canonical_files = sorted(
            p.relative_to(canonical).as_posix() for p in canonical.rglob("*") if p.is_file()
        )
        packaged_files = sorted(
            p.relative_to(packaged).as_posix() for p in packaged.rglob("*") if p.is_file()
        )
        self.assertEqual(canonical_files, packaged_files)
        for rel in canonical_files:
            self.assertEqual(
                (canonical / rel).read_bytes().replace(b"\r\n", b"\n"),
                (packaged / rel).read_bytes().replace(b"\r\n", b"\n"),
                f"Packaged intelligence file out of sync: {rel}",
            )


if __name__ == "__main__":
    unittest.main()
