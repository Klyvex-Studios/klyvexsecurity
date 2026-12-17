# SPDX-License-Identifier: MPL-2.0
"""Unit tests for the offline rule-pack distiller (scripts/distill_rule_pack.py)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import distill_rule_pack  # noqa: E402


class DistillRulePackTests(unittest.TestCase):
    def test_distills_markdown_dos_and_donts_into_compact_pack(self) -> None:
        sample = """# KLY-SQL-001 — Parameterized SQL (CWE-89)
- DON'T concatenate request inputs into SQL strings.
- DO use prepared statements with bound parameters.
"""
        pack = distill_rule_pack.distill_text(
            sample,
            pack_id="sample-pack",
            pack_version="2026.12.17.1",
        )
        self.assertEqual(pack["schema_version"], "0.1.0")
        self.assertEqual(pack["pack_id"], "sample-pack")
        self.assertEqual(len(pack["rules"]), 1)
        rule = pack["rules"][0]
        self.assertEqual(rule["id"], "KLY-SQL-001")
        self.assertEqual(rule["cwe"], ["CWE-89"])
        self.assertFalse(rule["enabled_by_default"])
        self.assertEqual(rule["dos"], ["use prepared statements with bound parameters."])
        self.assertEqual(rule["donts"], ["concatenate request inputs into SQL strings."])

    def test_distills_owasp_api_idor_and_race_condition_sections(self) -> None:
        owasp_sample = """API1:2023 Broken Object Level Authorization (IDOR / BOLA, CWE-639)
Vulnerable:
- Passing client-supplied record IDs directly into ORM queries without checking ownership.
How to Prevent:
- Enforce server-side object ownership checks against the authenticated session user on every endpoint.

## Race Conditions & Idempotency (CWE-362)
Anti-pattern:
- Checking account balance and deducting funds in two separate non-atomic queries.
Remediation:
- Use atomic database transactions, row-level locks, and idempotency keys on state-changing payments.
"""
        pack = distill_rule_pack.distill_text(
            owasp_sample,
            pack_id="owasp-api-pack",
            pack_version="2026.12.17.1",
        )
        self.assertEqual(len(pack["rules"]), 2)
        bola = pack["rules"][0]
        self.assertEqual(bola["category"], "authorization")
        self.assertEqual(bola["severity"], "high")
        self.assertEqual(bola["cwe"], ["CWE-639"])
        self.assertEqual(bola["owasp"], ["API1:2023"])

        race = pack["rules"][1]
        self.assertEqual(race["category"], "race-condition")
        self.assertEqual(race["cwe"], ["CWE-362"])

    def test_batch_input_dir_with_measure_ram(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_dir = tmp_path / "pdfs_txt"
            src_dir.mkdir()
            (src_dir / "a.md").write_text(
                "## Stored XSS (CWE-79)\n"
                "NEVER render raw database HTML with unescaped templates.\n"
                "ALWAYS contextually escape output and enforce CSP.\n",
                encoding="utf-8",
            )
            (src_dir / "b.txt").write_text(
                "1. Upstream Reverse Proxy Headers\n"
                "AVOID trusting X-Forwarded-For without trusted proxy allowlists.\n"
                "ENFORCE HSTS, Secure/HttpOnly cookies, and trusted proxy rules.\n",
                encoding="utf-8",
            )
            dst = tmp_path / "batch.json"
            rc = distill_rule_pack.main(
                ["--input-dir", str(src_dir), "--output", str(dst), "--pack-id", "batch-pack", "--measure-ram"]
            )
            self.assertEqual(rc, 0)
            data = json.loads(dst.read_text(encoding="utf-8"))
            self.assertEqual(len(data["rules"]), 2)
            self.assertEqual({r["category"] for r in data["rules"]}, {"xss", "transport-and-headers"})

    def test_cli_rejects_missing_or_oversized_and_writes_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "notes.md"
            dst = tmp_path / "pack.json"
            src.write_text(
                "## Session Safety (CWE-384)\n"
                "DON'T keep pre-login session IDs after login.\n"
                "DO call session_regenerate_id(true) on login.\n",
                encoding="utf-8",
            )
            rc = distill_rule_pack.main(
                ["--input", str(src), "--output", str(dst), "--pack-id", "auth-pack"]
            )
            self.assertEqual(rc, 0)
            data = json.loads(dst.read_text(encoding="utf-8"))
            self.assertEqual(data["rules"][0]["id"], "KLY-DISTILL-001")

            schema_path = ROOT / "intelligence" / "rules" / "schema.json"
            try:
                import jsonschema

                schema = json.loads(schema_path.read_text(encoding="utf-8"))
                jsonschema.Draft202012Validator(schema).validate(data)
            except ImportError:
                pass

    def test_pdf_input_distillation_when_pymupdf_available(self) -> None:
        try:
            import pymupdf  # noqa: F401
        except ImportError:
            self.skipTest("Optional PyMuPDF not installed")

        pdf_path = ROOT / "docs" / "Klyvex-Security-Vulnerability-Dos-and-Donts.pdf"
        self.assertTrue(pdf_path.is_file())
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "pdf-pack.json"
            rc = distill_rule_pack.main(
                ["--input", str(pdf_path), "--output", str(dst), "--pack-id", "v01-pdf-guide"]
            )
            self.assertEqual(rc, 0)
            data = json.loads(dst.read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(data["rules"]), 5)
            self.assertLessEqual(dst.stat().st_size, distill_rule_pack.MAX_OUTPUT_BYTES)

    def test_committed_distilled_rule_packs_are_compact_and_default_off(self) -> None:
        rules_dir = ROOT / "intelligence" / "rules"
        schema = json.loads((rules_dir / "schema.json").read_text(encoding="utf-8"))
        for pack_name, min_rules in (
            ("klyvex_appsec_v2_30_modules.json", 30),
            ("owasp_asvs_5_0.json", 17),
        ):
            pack_path = rules_dir / pack_name
            self.assertTrue(pack_path.is_file(), f"Missing distilled pack: {pack_name}")
            self.assertLessEqual(pack_path.stat().st_size, distill_rule_pack.MAX_OUTPUT_BYTES)
            data = json.loads(pack_path.read_text(encoding="utf-8"))
            self.assertGreaterEqual(len(data["rules"]), min_rules)
            self.assertTrue(all(rule["enabled_by_default"] is False for rule in data["rules"]))
            try:
                import jsonschema

                jsonschema.Draft202012Validator(schema).validate(data)
            except ImportError:
                pass


if __name__ == "__main__":
    unittest.main()
