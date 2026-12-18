# SPDX-License-Identifier: MPL-2.0
"""Cross-language verification tests for the PHP Shield Runtime MVP.

Runs runtime/php/tests/run_tests.php when PHP CLI is available (PATH or
C:\\xampp\\php\\php.exe) and validates all PHP-emitted event, risk, incident,
and rule JSON artifacts against the shared specifications in specification/.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC_DIR = ROOT / "specification"
PHP_RUNTIME_DIR = ROOT / "runtime" / "php"
PHP_TEST_RUNNER = PHP_RUNTIME_DIR / "tests" / "run_tests.php"
PHP_DEFAULT_RULES = PHP_RUNTIME_DIR / "rules" / "default_rules.json"

RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
RULE_ID_RE = re.compile(r"^KLY-[A-Z0-9]+-[0-9]{3}$")
STATUS_CLASS_RE = re.compile(r"^[1-5]xx$")


def locate_php() -> str | None:
    on_path = shutil.which("php")
    if on_path:
        return on_path
    xampp_php = Path(r"C:\xampp\php\php.exe")
    if xampp_php.is_file():
        return str(xampp_php)
    return None


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _assert_rfc3339(tc: unittest.TestCase, value: object, field: str) -> None:
    tc.assertIsInstance(value, str, f"{field} must be a string")
    tc.assertRegex(value, RFC3339_RE, f"{field} must be RFC3339 date-time: {value!r}")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    datetime.fromisoformat(normalized)


def _validate_manual_schema(
    tc: unittest.TestCase,
    kind: str,
    doc: dict,
    schemas: dict[str, dict],
) -> None:
    """Strict manual JSON Schema Draft 2020-12 checks matching specification/*.schema.json."""
    schema = schemas[kind]
    tc.assertIsInstance(doc, dict, f"{kind} must be a JSON object")

    allowed_props = set(schema["properties"].keys())
    if schema.get("additionalProperties") is False:
        extra = set(doc.keys()) - allowed_props
        tc.assertEqual(extra, set(), f"{kind} has disallowed additional properties: {sorted(extra)}")

    for req in schema["required"]:
        tc.assertIn(req, doc, f"{kind} missing required property {req!r}")

    tc.assertRegex(doc["schema_version"], SEMVER_RE)

    if kind == "event":
        tc.assertIsInstance(doc["event_id"], str)
        tc.assertGreaterEqual(len(doc["event_id"]), 1)
        tc.assertIsInstance(doc["event_version"], str)
        tc.assertGreaterEqual(len(doc["event_version"]), 1)
        tc.assertIn(doc["event_type"], schema["properties"]["event_type"]["enum"])
        _assert_rfc3339(tc, doc["occurred_at"], "event.occurred_at")
        tc.assertIsInstance(doc["application_id"], str)
        tc.assertGreaterEqual(len(doc["application_id"]), 1)
        for nullable_str in ("source_key", "account_key", "session_key", "route", "method"):
            if nullable_str in doc and doc[nullable_str] is not None:
                tc.assertIsInstance(doc[nullable_str], str)
        if doc.get("status_class") is not None:
            tc.assertIsInstance(doc["status_class"], str)
            tc.assertRegex(doc["status_class"], STATUS_CLASS_RE)
        if "outcome" in doc:
            tc.assertIn(doc["outcome"], schema["properties"]["outcome"]["enum"])
        tc.assertIsInstance(doc["features"], dict, "event.features must be a JSON object")
        for fk, fv in doc["features"].items():
            tc.assertIsInstance(fk, str)
            tc.assertTrue(
                fv is None or isinstance(fv, (str, int, float, bool)),
                f"event.features[{fk!r}] must be scalar or null, got {type(fv).__name__}",
            )
        if "metadata" in doc:
            tc.assertIsInstance(doc["metadata"], dict)

    elif kind == "risk":
        tc.assertTrue(_is_number(doc["score"]) and doc["score"] >= 0)
        tc.assertIn(doc["band"], schema["properties"]["band"]["enum"])
        _assert_rfc3339(tc, doc["calculated_at"], "risk.calculated_at")
        if "model_version" in doc:
            tc.assertIsInstance(doc["model_version"], str)
        tc.assertIsInstance(doc["contributions"], list)
        contrib_schema = schema["properties"]["contributions"]["items"]
        contrib_allowed = set(contrib_schema["properties"].keys())
        for contrib in doc["contributions"]:
            tc.assertIsInstance(contrib, dict)
            tc.assertEqual(set(contrib.keys()) - contrib_allowed, set())
            for req in contrib_schema["required"]:
                tc.assertIn(req, contrib)
            tc.assertRegex(contrib["rule_id"], RULE_ID_RE)
            tc.assertIsInstance(contrib["rule_version"], str)
            tc.assertTrue(_is_number(contrib["value"]) and contrib["value"] >= 0)
            tc.assertIsInstance(contrib["reason"], str)
            tc.assertGreaterEqual(len(contrib["reason"]), 1)
            if "evidence_refs" in contrib:
                refs = contrib["evidence_refs"]
                tc.assertIsInstance(refs, list)
                tc.assertEqual(len(refs), len(set(refs)), "contribution.evidence_refs must be unique")
                for ref in refs:
                    tc.assertIsInstance(ref, str)

    elif kind == "incident":
        for non_empty in ("incident_id", "application_id", "title", "classification"):
            tc.assertIsInstance(doc[non_empty], str)
            tc.assertGreaterEqual(len(doc[non_empty]), 1)
        tc.assertIn(doc["status"], schema["properties"]["status"]["enum"])
        tc.assertIn(doc["confidence"], schema["properties"]["confidence"]["enum"])
        _validate_manual_schema(tc, "risk", doc["risk"], schemas)
        if "rule_ids" in doc:
            tc.assertIsInstance(doc["rule_ids"], list)
            tc.assertEqual(len(doc["rule_ids"]), len(set(doc["rule_ids"])))
            for rid in doc["rule_ids"]:
                tc.assertRegex(rid, RULE_ID_RE)
        tc.assertIsInstance(doc["evidence_refs"], list)
        tc.assertEqual(len(doc["evidence_refs"]), len(set(doc["evidence_refs"])))
        for ref in doc["evidence_refs"]:
            tc.assertIsInstance(ref, str)
        tc.assertIsInstance(doc["timeline"], list)
        tl_schema = schema["properties"]["timeline"]["items"]
        tl_allowed = set(tl_schema["properties"].keys())
        for entry in doc["timeline"]:
            tc.assertIsInstance(entry, dict)
            tc.assertEqual(set(entry.keys()) - tl_allowed, set())
            for req in tl_schema["required"]:
                tc.assertIn(req, entry)
            _assert_rfc3339(tc, entry["occurred_at"], "timeline.occurred_at")
            tc.assertIsInstance(entry["type"], str)
            tc.assertIsInstance(entry["summary"], str)
            tc.assertGreaterEqual(len(entry["summary"]), 1)
            if "event_ref" in entry and entry["event_ref"] is not None:
                tc.assertIsInstance(entry["event_ref"], str)
        if "recommended_actions" in doc:
            tc.assertIsInstance(doc["recommended_actions"], list)
            for action in doc["recommended_actions"]:
                tc.assertIsInstance(action, str)
        if "metadata" in doc:
            tc.assertIsInstance(doc["metadata"], dict)
        _assert_rfc3339(tc, doc["created_at"], "incident.created_at")
        _assert_rfc3339(tc, doc["updated_at"], "incident.updated_at")

    elif kind == "rule":
        tc.assertRegex(doc["id"], RULE_ID_RE)
        for non_empty in ("version", "name", "category", "remediation"):
            tc.assertIsInstance(doc[non_empty], str)
            tc.assertGreaterEqual(len(doc[non_empty]), 1)
        tc.assertIsInstance(doc["scope"], list)
        tc.assertGreaterEqual(len(doc["scope"]), 1)
        tc.assertEqual(len(doc["scope"]), len(set(doc["scope"])))
        for sc in doc["scope"]:
            tc.assertIn(sc, ("codeguard", "runtime"))
        tc.assertIn(doc["severity"], schema["properties"]["severity"]["enum"])
        tc.assertIn(doc["default_confidence"], schema["properties"]["default_confidence"]["enum"])
        tc.assertIsInstance(doc["required_evidence"], list)
        tc.assertEqual(len(doc["required_evidence"]), len(set(doc["required_evidence"])))
        tc.assertIsInstance(doc["conditions"], dict)
        if "risk_contribution" in doc and doc["risk_contribution"] is not None:
            tc.assertTrue(_is_number(doc["risk_contribution"]) and doc["risk_contribution"] >= 0)
        for bkey in ("enabled_by_default", "experimental"):
            if bkey in doc:
                tc.assertIsInstance(doc[bkey], bool)


class PhpRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schemas = {
            name: json.loads((SPEC_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))
            for name in ("event", "risk", "incident", "rule")
        }
        cls.jsonschema_validators = None
        try:
            from jsonschema import Draft202012Validator, FormatChecker
            from referencing import Registry, Resource

            registry = Registry()
            for schema in cls.schemas.values():
                registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
            cls.jsonschema_validators = {
                name: Draft202012Validator(
                    schema,
                    registry=registry,
                    format_checker=FormatChecker(),
                )
                for name, schema in cls.schemas.items()
            }
        except ImportError:
            cls.jsonschema_validators = None

    def _assert_valid_against_schema(self, kind: str, doc: dict) -> None:
        _validate_manual_schema(self, kind, doc, self.schemas)
        if self.jsonschema_validators is not None:
            errors = list(self.jsonschema_validators[kind].iter_errors(doc))
            self.assertEqual(
                errors,
                [],
                f"{kind} failed jsonschema validation: "
                + "; ".join(f"{'.'.join(str(p) for p in e.absolute_path)}: {e.message}" for e in errors),
            )

    def test_composer_manifest_and_default_rules_match_schema(self) -> None:
        composer = json.loads((PHP_RUNTIME_DIR / "composer.json").read_text(encoding="utf-8"))
        self.assertEqual(composer["name"], "klyvex-studios/klyvex-security")
        self.assertEqual(composer["license"], "MPL-2.0")
        self.assertEqual(composer["autoload"]["psr-4"]["Klyvex\\Shield\\"], "src/")
        self.assertEqual(list(composer["require"].keys()), ["php"])

        rules = json.loads(PHP_DEFAULT_RULES.read_text(encoding="utf-8"))
        self.assertIsInstance(rules, list)
        rule_ids = [r["id"] for r in rules]
        self.assertEqual(
            rule_ids,
            ["KLY-RT-001", "KLY-RT-002", "KLY-RT-003", "KLY-RT-004", "KLY-RT-005", "KLY-RT-006", "KLY-RT-007"],
        )
        for rule in rules:
            self._assert_valid_against_schema("rule", rule)

    def test_php_syntax_lint_all_files(self) -> None:
        php_bin = locate_php()
        if php_bin is None:
            self.skipTest("PHP CLI not available on PATH or at C:\\xampp\\php\\php.exe")
        php_files = sorted(PHP_RUNTIME_DIR.rglob("*.php"))
        self.assertGreaterEqual(len(php_files), 10)
        for path in php_files:
            proc = subprocess.run(
                [php_bin, "-l", str(path)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"php -l failed for {path.relative_to(ROOT)}: {proc.stdout}\n{proc.stderr}",
            )

    def test_php_unit_suite_passes(self) -> None:
        php_bin = locate_php()
        if php_bin is None:
            self.skipTest("PHP CLI not available on PATH or at C:\\xampp\\php\\php.exe")
        proc = subprocess.run(
            [php_bin, str(PHP_TEST_RUNNER)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"PHP test suite failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        self.assertIn("0 failed", proc.stdout)

    def test_php_emitted_samples_conform_to_shared_json_schemas(self) -> None:
        php_bin = locate_php()
        if php_bin is None:
            self.skipTest("PHP CLI not available on PATH or at C:\\xampp\\php\\php.exe")
        proc = subprocess.run(
            [php_bin, str(PHP_TEST_RUNNER), "--emit-samples"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"PHP --emit-samples failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )

        samples = json.loads(proc.stdout)
        self.assertEqual(len(samples["events"]), 12)
        emitted_types = {ev["event_type"] for ev in samples["events"]}
        expected_types = set(self.schemas["event"]["properties"]["event_type"]["enum"])
        self.assertEqual(emitted_types, expected_types)

        for ev in samples["events"]:
            self._assert_valid_against_schema("event", ev)

        self.assertGreaterEqual(len(samples["risks"]), 5)
        for risk in samples["risks"]:
            self._assert_valid_against_schema("risk", risk)

        self.assertEqual(len(samples["incidents"]), 7)
        incident_rule_ids = sorted(rid for inc in samples["incidents"] for rid in inc["rule_ids"])
        self.assertEqual(
            incident_rule_ids,
            ["KLY-RT-001", "KLY-RT-002", "KLY-RT-003", "KLY-RT-004", "KLY-RT-005", "KLY-RT-006", "KLY-RT-007"],
        )
        for inc in samples["incidents"]:
            self._assert_valid_against_schema("incident", inc)

        for rule in samples["rules"]:
            self._assert_valid_against_schema("rule", rule)

        # Ensure no raw IP/email/session strings leaked into emitted samples.
        raw_json = proc.stdout
        for forbidden in (
            "198.51.100.",
            "203.0.113.",
            "example.test",
            "raw-session-unrotated",
            "sess-clean-1",
            "?next=/home",
        ):
            self.assertNotIn(forbidden, raw_json)


if __name__ == "__main__":
    unittest.main()
