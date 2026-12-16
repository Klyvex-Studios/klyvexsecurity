"""No-network regression tests for Gemini release authorization."""
import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "scripts" / "gemini_merge_gate.py"
spec = importlib.util.spec_from_file_location("gemini_merge_gate", SOURCE)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
SHA = "a" * 40
BASE = "b" * 40
REPO = "Klyvex-Studios/klyvexsecurity"


def checks(extra=()):
    names = list(gate.BASE_CHECKS) + list(extra)
    return {"total_count": len(names), "check_runs": [
        {"name": name, "status": "completed", "conclusion": "success",
         "started_at": "2026-11-06T10:00:00Z"}
        for name in names
    ]}


class GeminiGateTests(unittest.TestCase):
    def test_complete_low_risk_can_pass(self):
        patch_obj = SimpleNamespace(truncated=False, omitted=())
        self.assertEqual(gate.gemini_verdict(
            patch_obj, [("gemini-3-flash-preview", {"risk": "low", "findings": []})],
            False), (True, "Gemini low-risk assessments and verified CI; low-severity advisories retained"))

    def test_partial_diff_cannot_pass(self):
        for truncated, omitted, count in [(True, (), True), (False, ("secret",), True),
                                          (False, (), False)]:
            result, _ = gate.gemini_verdict(
                SimpleNamespace(truncated=truncated, omitted=omitted),
                [("gemini-3-flash-preview", {"risk": "low", "findings": []})],
                False, count)
            self.assertFalse(result)

    def test_pro_escalation_cannot_be_skipped(self):
        patch_obj = SimpleNamespace(truncated=False, omitted=())
        flash = [("gemini-3-flash-preview", {"risk": "low", "findings": []})]
        self.assertFalse(gate.gemini_verdict(patch_obj, flash, True)[0])
        pro = ("gemini-3.1-pro-preview", {"risk": "low", "findings": []})
        self.assertTrue(gate.gemini_verdict(patch_obj, flash + [pro], True)[0])

    def test_model_findings_block(self):
        p = SimpleNamespace(truncated=False, omitted=())
        for review in (
            {"risk": "medium", "findings": []},
            {"risk": "low", "findings": [{"severity": "medium"}]},
            {"risk": "low", "findings": [{"severity": "high"}]},
            {"risk": "low", "findings": [{"severity": "critical"}]},
            {"risk": "low", "findings": [{}]},
            {"risk": "low"},
        ):
            self.assertFalse(gate.gemini_verdict(p, [("flash", review)], False)[0])

    def test_low_severity_observation_remains_advisory(self):
        p = SimpleNamespace(truncated=False, omitted=())
        observation = {"risk": "low", "findings": [
            {"severity": "low", "file": "codeguard/scanners/index_blobs.py",
             "evidence": "Keep parser limits synchronized",
             "recommendation": "Check limit consistency in tests"}
        ]}
        allowed, reason = gate.gemini_verdict(
            p, [("gemini-3-flash-preview", observation),
                ("gemini-3.1-pro-preview", {"risk": "low", "findings": []})],
            True,
        )
        self.assertTrue(allowed, reason)

    def test_legacy_quota_audit_is_not_treated_as_code_failure(self):
        result = checks()
        result["check_runs"].append({"name": "audit-prs", "status": "completed",
                                     "conclusion": "failure"})
        result["total_count"] += 1
        self.assertEqual(gate.check_ci(lambda *args: result, REPO, SHA, ()),
                         gate.BASE_CHECKS)

    def test_batch_audit_changes_require_existing_validated_reviewer_ci(self):
        # The new workflow is not present on default branch before bootstrap.
        # Existing validate-reviewer runs offline batch tests in the PR.
        required = ("scripts/vertex_batch_review.py", "tests/test_vertex_batch_review.py",
                    ".github/workflows/vertex-batch-review.yml")
        for path in required:
            with self.assertRaisesRegex(RuntimeError, "validate-reviewer"):
                gate.check_ci(lambda *args: checks(), REPO, SHA, (path,))
            passed = checks(extra=("validate-reviewer",))
            self.assertIn("validate-reviewer",
                          gate.check_ci(lambda *args: passed, REPO, SHA, (path,)))

    def test_real_failed_or_missing_ci_blocks(self):
        broken = checks()
        broken["check_runs"][0]["conclusion"] = "failure"
        with self.assertRaises(RuntimeError):
            gate.check_ci(lambda *args: broken, REPO, SHA, ())
        base_only = checks()
        self.assertEqual(gate.check_ci(lambda *args: base_only, REPO, SHA, ("codeguard/core.py",)),
                         gate.BASE_CHECKS)
        other = checks()
        other["check_runs"].append({"name": "mystery-security-job", "status": "completed",
                                    "conclusion": "failure"})
        other["total_count"] += 1
        with self.assertRaises(RuntimeError):
            gate.check_ci(lambda *args: other, REPO, SHA, ())

    def test_stale_head_refuses_release(self):
        wrong = {"state": "open", "draft": False, "mergeable": True,
                 "head": {"sha": "c" * 40, "repo": {"full_name": REPO}},
                 "base": {"sha": BASE, "ref": "main"}}
        with self.assertRaises(RuntimeError):
            gate.check_pr(lambda *args: wrong, REPO, 22, SHA, BASE)

    def test_trusted_context_mandatory(self):
        with patch.dict(os.environ, {"GITHUB_REF": "refs/pull/22/merge",
                                     "GITHUB_EVENT_NAME": "pull_request",
                                     "DRY_RUN": "false"}):
            with self.assertRaises(RuntimeError):
                gate.finalize(None, REPO, 22, SHA, BASE, (), None, [], False, True)

    def test_workflow_run_merge_requires_matching_ci_pr_identity(self):
        with patch.dict(os.environ, {'GITHUB_REF': 'refs/heads/main',
                                     'GITHUB_EVENT_NAME': 'workflow_run',
                                     'DRY_RUN': 'false',
                                     'TRIGGERED_CI_PR_NUMBER': '23'}):
            with self.assertRaisesRegex(RuntimeError, 'identity mismatch'):
                gate.finalize(None, REPO, 24, SHA, BASE, (), None, [], False, True)

    def test_single_expected_sha_merge_and_no_human_approval_forgery(self):
        pr = {"state": "open", "draft": False, "mergeable": True,
              "head": {"sha": SHA, "repo": {"full_name": REPO}},
              "base": {"sha": BASE, "ref": "main"}}
        calls = []
        def api(method, path, payload=None):
            calls.append((method, path, payload))
            if "/pulls/22/merge" in path:
                self.assertEqual(payload["sha"], SHA)
                return {"merged": True, "sha": "c" * 40}
            if path.endswith("/pulls/22"):
                return pr
            if path == "/graphql":
                return {"data": {"repository": {"pullRequest": {"reviewThreads": {
                    "nodes": [], "pageInfo": {"hasNextPage": False}}}}}}
            if "/check-runs" in path:
                return checks()
            if "/statuses/" in path:
                self.assertEqual(payload["state"], "success")
                self.assertIn("Gemini AI", payload["description"])
                return {}
            raise AssertionError(path)
        settings = {"GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "schedule",
                    "DRY_RUN": "false", "KLYVEX_VERTEX_AUTOMERGE_ENABLED": "true"}
        patch_obj = SimpleNamespace(truncated=False, omitted=())
        reviews = [("gemini-3-flash-preview", {"risk": "low", "findings": []})]
        with patch.dict(os.environ, settings):
            outcome = gate.finalize(api, REPO, 22, SHA, BASE, (), patch_obj,
                                    reviews, False, True)
        self.assertEqual(outcome, "merged")
        self.assertEqual(sum(path.endswith("/merge") for _, path, _ in calls), 1)
        self.assertFalse(any("/reviews" in path for _, path, _ in calls))

    def test_approval_without_automerge_does_not_merge(self):
        pr = {"state": "open", "draft": False, "mergeable": True,
              "head": {"sha": SHA, "repo": {"full_name": REPO}},
              "base": {"sha": BASE, "ref": "main"}}
        calls = []
        def api(method, path, payload=None):
            calls.append(path)
            if path.endswith("/pulls/22"):
                return pr
            if path == "/graphql":
                return {"data": {"repository": {"pullRequest": {"reviewThreads": {
                    "nodes": [], "pageInfo": {"hasNextPage": False}}}}}}
            if "/check-runs" in path:
                return checks()
            if "/statuses/" in path:
                return {}
            raise AssertionError(path)
        with patch.dict(os.environ, {
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "DRY_RUN": "false",
            "KLYVEX_VERTEX_AUTOMERGE_ENABLED": "false",
        }):
            outcome = gate.finalize(api, REPO, 22, SHA, BASE, (),
                SimpleNamespace(truncated=False, omitted=()),
                [("gemini-3-flash-preview", {"risk": "low", "findings": []})],
                False, True)
        self.assertEqual(outcome, "approved-not-merged")
        self.assertFalse(any(p.endswith("/merge") for p in calls))


if __name__ == "__main__":
    unittest.main()
