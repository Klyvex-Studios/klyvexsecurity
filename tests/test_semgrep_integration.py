"""Credential-free tests for Semgrep -> Klyvex CI -> Gemini ordering."""
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import gemini_merge_gate as gate
import vertex_batch_review as batch

SHA = "a" * 40
REPO = "Org/Repo"

def successful_checks():
    names = gate.BASE_CHECKS
    return {"total_count": len(names), "check_runs": [
        {"name": name, "status": "completed", "conclusion": "success",
         "started_at": "2026-11-09T00:00:00Z"} for name in names
    ]}

class SemgrepIntegrationTests(unittest.TestCase):
    def test_semgrep_is_mandatory_not_an_advisory_label(self):
        self.assertIn("Semgrep SAST", gate.BASE_CHECKS)
        checks = successful_checks()
        checks["check_runs"] = [c for c in checks["check_runs"]
                                 if c["name"] != "Semgrep SAST"]
        checks["total_count"] = len(checks["check_runs"])
        with self.assertRaisesRegex(RuntimeError, "Semgrep SAST"):
            gate.check_ci(lambda *args: checks, REPO, SHA, ())
        checks = successful_checks()
        for c in checks["check_runs"]:
            if c["name"] == "Semgrep SAST":
                c["conclusion"] = "failure"
        with self.assertRaisesRegex(RuntimeError, "Semgrep SAST"):
            gate.check_ci(lambda *args: checks, REPO, SHA, ())

    def test_free_gates_block_gemini_batch_without_spending(self):
        candidate = {"number": 23, "state": "open", "draft": True,
                     "head": {"sha": SHA, "repo": {"full_name": REPO}},
                     "base": {"sha": "b" * 40, "ref": "parent"}}
        with patch.dict(os.environ, {
            "GITHUB_REPOSITORY": REPO, "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "schedule",
            "BATCH_SHARD_COUNT": "1", "BATCH_SHARD": "0",
            "BATCH_MAX_PRS": "2", "DRY_RUN": "false",
            "KLYVEX_REQUIRE_FREE_GATES": "true",
            "RETRY_PRIOR_BATCH_CLAIMS": "false",
        }):
            with patch.object(batch, "all_open_prs", return_value=[candidate]):
                with patch.object(batch, "attempted", return_value=False):
                    with patch.object(batch, "free_gates_pass", return_value=False):
                        with patch.object(batch, "review_one") as paid:
                            batch.run()
                            paid.assert_not_called()

    def test_batch_gate_uses_exact_head_checks(self):
        candidate = {"number": 23, "head": {"sha": SHA}}
        with patch.object(batch, "files_for_pr", return_value=[
                {"filename": "security/core.py"}]):
            with patch.object(gate, "check_ci", side_effect=RuntimeError(
                    "Required exact-head CI missing/failed: Semgrep SAST")) as ci:
                self.assertFalse(batch.free_gates_pass(REPO, candidate))
                ci.assert_called_once()
                self.assertEqual(ci.call_args.args[2], SHA)

    def test_workflows_enforce_order_and_no_semgrep_cloud_token(self):
        comprehensive = (ROOT / ".github/workflows/comprehensive-validation.yml").read_text()
        batch_workflow = (ROOT / ".github/workflows/vertex-batch-review.yml").read_text()
        self.assertIn("name: Semgrep SAST", comprehensive)
        self.assertGreaterEqual(comprehensive.count("needs: semgrep-sast"), 2)
        self.assertIn("semgrep scan --config .semgrep/klyvex-security.yml", comprehensive)
        self.assertIn("SEMGREP_SEND_METRICS: 'off'", comprehensive)
        self.assertNotIn("SEMGREP_APP_TOKEN", comprehensive)
        self.assertIn("KLYVEX_REQUIRE_FREE_GATES: 'true'", batch_workflow)

if __name__ == "__main__":
    unittest.main()
