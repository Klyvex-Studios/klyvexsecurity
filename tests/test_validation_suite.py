# SPDX-License-Identifier: MPL-2.0
"""Comprehensive verification tests for Klyvex Shield's detection validation suite."""

from __future__ import annotations

import json
import math
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import scripts.run_validation_suite as validation_runner

REPO_ROOT = Path(__file__).resolve().parents[1]
SCENARIOS_PATH = REPO_ROOT / "tests" / "fixtures" / "validation" / "runtime_scenarios.json"

EXPECTED_STATIC_RULES = (
    "KLY-TLS-001",
    "KLY-CORS-001",
    "KLY-DESER-001",
    "KLY-CRYPTO-001",
    "KLY-ORM-001",
    "KLY-CSP-001",
    "KLY-HDR-001",
    "KLY-GIT-001",
    "KLY-GIT-002",
    "KLY-GIT-003",
    "KLY-DEP-001",
    "KLY-DEP-002",
    "KLY-DEP-003",
    "KLY-SESSION-001",
    "KLY-SESSION-002",
    "KLY-FILE-001",
    "KLY-FILE-002",
    "KLY-SQL-001",
    "KLY-XSS-001",
    "KLY-CSRF-001",
    "KLY-RATE-001",
    "KLY-CODE-001",
)
EXPECTED_RUNTIME_RULES = (
    "KLY-RT-001",
    "KLY-RT-002",
    "KLY-RT-003",
    "KLY-RT-004",
    "KLY-RT-005",
    "KLY-RT-006",
    "KLY-RT-007",
)


def _assert_positive_finite(tc: unittest.TestCase, value: object, label: str) -> None:
    tc.assertIsInstance(value, (int, float), f"{label} must be numeric")
    tc.assertNotIsInstance(value, bool, f"{label} must not be bool")
    tc.assertTrue(math.isfinite(float(value)), f"{label} must be finite")
    tc.assertGreater(float(value), 0.0, f"{label} must be positive")


class ValidationSuiteTests(unittest.TestCase):
    report: dict[str, object]
    php_available: bool

    @classmethod
    def setUpClass(cls) -> None:
        cls.php_available = validation_runner.locate_php() is not None
        cls.report = validation_runner.run_validation_suite(run_benchmarks=True)

    def test_overall_validation_passes_with_zero_fp_and_fn(self) -> None:
        self.assertTrue(self.report["overall_passed"])
        self.assertEqual(self.report["schema_version"], "0.1.0")

        summary = self.report["summary"]
        self.assertEqual(summary["false_positives"], 0)
        self.assertEqual(summary["false_negatives"], 0)
        self.assertEqual(summary["overall_precision"], 1.0)
        self.assertEqual(summary["overall_recall"], 1.0)
        self.assertGreaterEqual(summary["true_positives"], 50)
        self.assertGreaterEqual(summary["true_negatives"], 60)

    def test_all_static_and_runtime_rules_evaluated(self) -> None:
        by_id = {entry["rule_id"]: entry for entry in self.report["rule_metrics"]}
        for rule_id in EXPECTED_STATIC_RULES:
            self.assertIn(rule_id, by_id)
            metric = by_id[rule_id]
            self.assertTrue(metric["rule_version"])
            self.assertEqual(metric["false_positives"], 0, f"{rule_id} unexpected FP")
            self.assertEqual(metric["false_negatives"], 0, f"{rule_id} unexpected FN")
            self.assertEqual(metric["precision"], 1.0)
            self.assertEqual(metric["recall"], 1.0)
            self.assertIn(metric["graduation_status"], ("default_on_ready", "experimental_hold"))

        if self.php_available:
            for rule_id in EXPECTED_RUNTIME_RULES:
                self.assertIn(rule_id, by_id)
                metric = by_id[rule_id]
                self.assertEqual(metric["surface"], "runtime-php")
                self.assertEqual(metric["rule_version"], "0.1.0")
                self.assertEqual(metric["false_positives"], 0)
                self.assertEqual(metric["false_negatives"], 0)
                self.assertEqual(metric["precision"], 1.0)
                self.assertEqual(metric["recall"], 1.0)

    def test_graduation_recommendations_enforce_safety_gates(self) -> None:
        by_id = {entry["rule_id"]: entry for entry in self.report["rule_metrics"]}
        for rule_id in (
            "KLY-GIT-001",
            "KLY-GIT-002",
            "KLY-DEP-001",
            "KLY-DEP-002",
            "KLY-DEP-003",
            "KLY-SESSION-001",
        ):
            self.assertEqual(by_id[rule_id]["graduation_status"], "default_on_ready")
            self.assertTrue(by_id[rule_id]["graduation_rationale"])

        for rule_id in (
            "KLY-GIT-003",
            "KLY-SESSION-002",
            "KLY-FILE-001",
            "KLY-FILE-002",
            "KLY-SQL-001",
            "KLY-XSS-001",
            "KLY-CSRF-001",
            "KLY-RATE-001",
            "KLY-CODE-001",
        ):
            self.assertEqual(by_id[rule_id]["graduation_status"], "experimental_hold")
            self.assertFalse(by_id[rule_id]["currently_enabled_by_default"])

    def test_coverage_boundaries_enforced(self) -> None:
        boundaries = self.report["coverage_boundary_checks"]
        self.assertEqual(
            boundaries["generic_php_unsupported_rules"],
            ["KLY-CSRF-001", "KLY-RATE-001"],
        )
        self.assertEqual(
            boundaries["generic_node_unsupported_rules"],
            ["KLY-CSRF-001", "KLY-RATE-001"],
        )
        self.assertTrue(boundaries["rate_001_never_confirmed"])
        self.assertTrue(boundaries["code_001_in_memory_php_eval_checked"])

    def test_runtime_scenarios_and_threshold_tuning_track_rule_versions(self) -> None:
        rt = self.report["runtime_validation"]
        if not self.php_available:
            self.assertEqual(rt["status"], "skipped")
            return

        self.assertEqual(rt["status"], "passed")
        self.assertTrue(rt["php_version"])
        self.assertTrue(rt["privacy_audit"]["passed"])
        self.assertEqual(rt["privacy_audit"]["leaks_detected"], 0)

        for scenario in rt["baseline_scenarios"]:
            self.assertTrue(scenario["passed"], f"Baseline runtime scenario failed: {scenario['id']}")
            self.assertIsInstance(scenario["rule_versions"], dict)
            if scenario["label"] == "safe":
                self.assertEqual(scenario["incident_count"], 0)
            else:
                self.assertGreaterEqual(scenario["incident_count"], 1)
                for rid in scenario["matched_rule_ids"]:
                    self.assertEqual(scenario["rule_versions"].get(rid), "0.1.0")

        tuning = rt["threshold_tuning"]
        self.assertEqual([t["rule_id"] for t in tuning], list(EXPECTED_RUNTIME_RULES))
        for item in tuning:
            self.assertTrue(item["tuning_verified"], f"Tuning failed for {item['rule_id']}")
            self.assertGreaterEqual(item["baseline_benign_incidents"], 1)
            self.assertGreaterEqual(item["baseline_attack_incidents"], 1)
            self.assertEqual(item["tuned_benign_incidents"], 0)
            self.assertGreaterEqual(item["tuned_attack_incidents"], 1)
            self.assertEqual(item["baseline_recorded_rule_version"], "0.1.0")
            self.assertEqual(item["tuned_recorded_rule_version"], "0.1.1-tuned")

    def test_benchmarks_populated_and_finite(self) -> None:
        cg = self.report["benchmarks"]["codeguard"]
        self.assertIn("small_repo", cg)
        self.assertIn("medium_repo", cg)

        for profile in ("small_repo", "medium_repo"):
            data = cg[profile]
            self.assertGreater(data["file_count"], 0)
            _assert_positive_finite(self, data["combined_elapsed_ms"], f"{profile}.combined_elapsed_ms")
            _assert_positive_finite(self, data["combined_files_per_sec"], f"{profile}.combined_files_per_sec")
            _assert_positive_finite(self, data["combined_ms_per_file"], f"{profile}.combined_ms_per_file")
            for scanner_name in (
                "git-path-metadata",
                "git-ignore-coverage",
                "dependency-inventory",
                "language-rules",
            ):
                sc = data["per_scanner"][scanner_name]
                _assert_positive_finite(self, sc["elapsed_ms"], f"{profile}.{scanner_name}.elapsed_ms")
                _assert_positive_finite(self, sc["files_per_sec"], f"{profile}.{scanner_name}.files_per_sec")

        if self.php_available:
            rt_bench = self.report["benchmarks"]["runtime_php"]
            self.assertEqual(rt_bench["event_count"], 2000)
            _assert_positive_finite(self, rt_bench["elapsed_ms"], "runtime_php.elapsed_ms")
            _assert_positive_finite(self, rt_bench["events_per_sec"], "runtime_php.events_per_sec")
            _assert_positive_finite(self, rt_bench["ms_per_event"], "runtime_php.ms_per_event")
            stats = rt_bench["correlation_stats"]
            self.assertLessEqual(stats["tracked_sessions"], stats["limits"]["max_tracked_sessions"])
            for count in stats["tracked_keys_by_rule"].values():
                self.assertLessEqual(count, stats["limits"]["max_keys_per_rule"])

    def test_zero_raw_secret_or_pii_leakage(self) -> None:
        leak_check = self.report["secret_leakage_check"]
        self.assertTrue(leak_check["passed"])
        self.assertEqual(leak_check["leaks_detected"], 0)
        self.assertGreaterEqual(leak_check["canaries_checked"], 10)

        serialized_json = json.dumps(self.report, sort_keys=True, ensure_ascii=True)
        rendered_md = validation_runner.render_markdown(self.report)
        for canary in validation_runner._SECRET_CANARIES:
            self.assertNotIn(canary, serialized_json)
            self.assertNotIn(canary, rendered_md)

    def test_markdown_rendering_and_cli_output_file(self) -> None:
        md = validation_runner.render_markdown(self.report)
        self.assertIn("# Klyvex Shield Validation Suite Summary", md)
        self.assertIn("| `KLY-GIT-001` |", md)
        self.assertIn("| `KLY-DEP-001` |", md)
        self.assertIn("| `KLY-SQL-001` |", md)
        if self.php_available:
            self.assertIn("## Runtime Threshold Tuning & Rule-Version Tracking", md)
            self.assertIn("0.1.1-tuned", md)

        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "validation_out.json"
            out_md = Path(tmp) / "validation_out.md"
            with mock.patch.object(
                validation_runner,
                "run_validation_suite",
                return_value=self.report,
            ) as mocked_run:
                exit_json = validation_runner.main(
                    ["--format", "json", "--skip-benchmarks", "--output", str(out_json)]
                )
                exit_md = validation_runner.main(
                    ["--format", "markdown", "--output", str(out_md)]
                )
            self.assertEqual(exit_json, 0)
            self.assertEqual(exit_md, 0)
            self.assertEqual(mocked_run.call_count, 2)
            self.assertEqual(mocked_run.call_args_list[0].kwargs, {"run_benchmarks": False})
            self.assertEqual(mocked_run.call_args_list[1].kwargs, {"run_benchmarks": True})
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(parsed["overall_passed"])
            self.assertIn("# Klyvex Shield Validation Suite Summary", out_md.read_text(encoding="utf-8"))

    def test_graceful_skip_when_php_cli_absent(self) -> None:
        with mock.patch.object(validation_runner, "locate_php", return_value=None):
            accs, rt_report = validation_runner._evaluate_php_runtime(run_benchmarks=False)
        self.assertEqual(accs, [])
        self.assertEqual(rt_report["status"], "skipped")
        self.assertIn("PHP CLI not found", rt_report["reason"])
        self.assertTrue(rt_report["privacy_audit"]["passed"])

    def test_runtime_scenarios_fixture_json_covers_all_rules(self) -> None:
        doc = json.loads(SCENARIOS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(doc["schema_version"], "0.1.0")
        baseline_rules = {
            rid
            for sc in doc["baseline_scenarios"]
            for rid in sc["expected"].get("rule_ids", [])
        }
        self.assertEqual(baseline_rules, set(EXPECTED_RUNTIME_RULES))
        tuning_rules = [tc["rule_id"] for tc in doc["threshold_tuning_scenarios"]]
        self.assertEqual(tuning_rules, list(EXPECTED_RUNTIME_RULES))


if __name__ == "__main__":
    unittest.main()
