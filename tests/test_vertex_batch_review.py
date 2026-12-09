"""Credential-free regression checks for cost-bounded all-PR diagnostic scans."""
import os
import sys
from pathlib import Path
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import vertex_batch_review as batch


REPO = "Org/Repo"
SHA = "a" * 40
BASE = "b" * 40


def pr(number=22, *, sha=SHA, base=BASE, draft=True, base_ref="parent"):
    return {"number": number, "state": "open", "draft": draft,
            "head": {"sha": sha, "repo": {"full_name": REPO}},
            "base": {"sha": base, "ref": base_ref},
            "changed_files": 1}


class BatchTests(unittest.TestCase):
    def test_legacy_recovery_rejects_bot_identity_without_verified_id(self):
        status = {"context": batch.review.COST_GUARD_CONTEXT,
                  "description": "PR #25 base " + BASE,
                  "creator": {"login": "github-actions[bot]"},
                  "created_at": "2026-11-07T10:08:31Z"}
        with patch.object(batch.review, "api", return_value=[status]):
            self.assertFalse(batch.historical_legacy_status_only(REPO, 25, SHA))
        status["creator"]["id"] = 41898282
        with patch.object(batch.review, "api", return_value=[status]):
            self.assertTrue(batch.historical_legacy_status_only(REPO, 25, SHA))
        status["creator"]["id"] = 999999
        with patch.object(batch.review, "api", return_value=[status]):
            self.assertFalse(batch.historical_legacy_status_only(REPO, 25, SHA))

    def test_review_receipt_requires_verified_bot_identity(self):
        receipt = {"user": {"login": "github-actions[bot]"}}
        self.assertFalse(batch.review.trusted_review_comment(receipt))
        receipt["user"]["id"] = 41898282
        self.assertTrue(batch.review.trusted_review_comment(receipt))
        receipt["user"]["id"] = 999999
        self.assertFalse(batch.review.trusted_review_comment(receipt))

    def test_sharding_includes_all_drafts_and_child_branches_without_duplication(self):
        prs = [pr(i, sha=format(i, "040x")) for i in range(22, 131)]
        assignments = [[p["number"] for p in prs if batch.eligible(p, REPO, shard, 6)]
                       for shard in range(6)]
        flattened = [n for group in assignments for n in group]
        self.assertEqual(sorted(flattened), list(range(22, 131)))
        self.assertEqual(len(flattened), len(set(flattened)))
        self.assertTrue(batch.eligible(pr(23), REPO, 23 % 6, 6))
        self.assertFalse(batch.eligible(pr(23), REPO, (23 + 1) % 6, 6))
        external = pr(23)
        external["head"]["repo"]["full_name"] = "attacker/Repo"
        self.assertFalse(batch.eligible(external, REPO, 23 % 6, 6))

    def test_exact_head_and_parent_audit_marker(self):
        self.assertIn("pr=22", batch.audit_marker(22, SHA, BASE))
        self.assertIn("base=" + BASE, batch.audit_marker(22, SHA, BASE))
        with self.assertRaises(ValueError):
            batch.audit_marker(22, SHA, "not-a-sha")

    def test_prior_cost_claim_vetoes_repeating_paid_review(self):
        with patch.object(batch.review, "comments", return_value=[]):
            with patch.object(batch.review, "inference_attempted", return_value=True) as claim:
                self.assertTrue(batch.attempted(REPO, pr()))
        claim.assert_called_once_with(REPO, 22, SHA)

    def test_explicit_recovery_can_override_old_status_but_not_comment_claim(self):
        item = pr()
        with patch.object(batch.review, "comments", return_value=[]):
            with patch.object(batch.review, "inference_attempted", return_value=True):
                self.assertTrue(batch.attempted(REPO, item))
                self.assertFalse(batch.attempted(REPO, item, allow_status_retry=True))
        with patch.object(batch.review, "comments", return_value=[{
                "user": {"login": "github-actions[bot]", "id": 41898282},
                "body": batch.COST_CLAIM_MARKER.format(pr=22, sha=SHA)}]):
            with patch.object(batch.review, "inference_attempted") as historical:
                self.assertTrue(batch.attempted(REPO, item, allow_status_retry=True))
        historical.assert_not_called()

    def test_schedule_cannot_override_previous_paid_claims(self):
        with patch.dict(os.environ, {
                "GITHUB_REPOSITORY": REPO, "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "schedule", "RETRY_PRIOR_BATCH_CLAIMS": "true"}):
            with patch.object(batch, "all_open_prs") as inventory:
                with self.assertRaisesRegex(RuntimeError, "explicit trusted-main"):
                    batch.run()
        inventory.assert_not_called()

    def test_prior_audit_comment_also_vetoes_spend(self):
        with patch.object(batch.review, "comments", return_value=[
            {"user": {"login": "github-actions[bot]", "id": 41898282}, "body": batch.audit_marker(22, SHA, BASE)}]):
            with patch.object(batch.review, "inference_attempted") as claim:
                self.assertTrue(batch.attempted(REPO, pr()))
        claim.assert_not_called()

    def test_changed_commit_is_new_cost_guard_identity(self):
        new = pr(22, sha="c" * 40)
        with patch.object(batch.review, "comments", return_value=[
            {"user": {"login": "github-actions[bot]", "id": 41898282}, "body": batch.audit_marker(22, SHA, BASE)}]):
            with patch.object(batch.review, "inference_attempted", return_value=False):
                self.assertFalse(batch.attempted(REPO, new))

    def test_bounded_controls_reject_unlimited_spend(self):
        for invalid in ("NaN", "inf", "-1", "100"):
            with patch.dict(os.environ, {"BATCH_MAX_ESTIMATED_USD": invalid}):
                with self.assertRaises(RuntimeError):
                    batch.bounded_budget("BATCH_MAX_ESTIMATED_USD", 0.5, 1.0)
        with patch.dict(os.environ, {"BATCH_MAX_PRS": "200"}):
            with self.assertRaises(RuntimeError):
                batch.bounded_int("BATCH_MAX_PRS", 2, 1, 3)

    def test_incomplete_diff_fails_before_cost_claim_and_paid_models(self):
        from types import SimpleNamespace
        for truncated, omitted, count in (
                (True, [], 1),
                (False, ["secret.txt"], 1),
                (False, [], 2)):
            item = pr()
            item["changed_files"] = count
            sample = SimpleNamespace(
                text="+safe patch", truncated=truncated, omitted=omitted,
                high_risk=False, paths=["codeguard/core.py"])
            with self.subTest(truncated=truncated, omitted=omitted, count=count):
                with patch.object(batch, "unchanged", return_value=True):
                    with patch.object(batch, "files_for_pr", return_value=[
                            {"filename": "codeguard/core.py", "patch": "+safe patch"}]):
                        with patch.object(batch.review, "package_diff", return_value=sample):
                            with patch.object(batch.review, "api") as gh:
                                with patch.object(batch.review, "vertex_request") as paid:
                                    with self.assertRaisesRegex(RuntimeError, "Incomplete diagnostic diff"):
                                        batch.review_one(REPO, item, 0.5, 0.25, False)
                gh.assert_not_called()
                paid.assert_not_called()

    def test_dry_run_never_calls_paid_models_or_posts_a_cost_claim(self):
        with patch.object(batch, "unchanged", return_value=True):
            with patch.object(batch, "files_for_pr", return_value=[
                    {"filename": "docs/readme.md", "patch": "+safe"}]):
                with patch.object(batch.review, "vertex_request") as model:
                    with patch.object(batch.review, "api") as gh:
                        amount = batch.review_one(REPO, pr(), 0.5, 0.25, True)
        self.assertGreater(amount, 0)
        model.assert_not_called()
        gh.assert_not_called()

    def test_draft_audit_cost_claim_precedes_models_and_never_merges(self):
        events = []
        def gh(method, path, payload=None):
            events.append((method, path, payload))
            if method == "POST":
                return {}
            raise AssertionError((method, path))
        def fake_vertex(model, context, tokens, paths):
            events.append(("PAID", model, None))
            self.assertIn("draft=True", context)
            self.assertIn("base commit " + BASE, context)
            return ({"risk": "low", "summary": "Checked", "findings": []}, 0.02)
        with patch.object(batch, "unchanged", return_value=True):
            with patch.object(batch, "files_for_pr", return_value=[
                    {"filename": "codeguard/core.py", "patch": "+pass"}]):
                with patch.object(batch.review, "api", side_effect=gh):
                    with patch.object(batch.review, "vertex_request", side_effect=fake_vertex):
                        amount = batch.review_one(REPO, pr(), 0.5, 0.25, False)
        self.assertGreater(amount, 0)
        self.assertEqual(sum(x[0] == "PAID" for x in events), 1)
        self.assertEqual(next(x[1] for x in events if x[0] == "PAID"), batch.review.PRO)
        self.assertEqual(events[0][0], "POST")
        self.assertIn("/issues/22/comments", events[0][1])
        self.assertIn(batch.COST_CLAIM_MARKER.format(pr=22, sha=SHA), events[0][2]["body"])
        self.assertTrue(events[-1][1].endswith("/issues/22/comments"))
        body = events[-1][2]["body"]
        self.assertIn(batch.audit_marker(22, SHA, BASE), body)
        self.assertNotIn(batch.review.marker(SHA), body)
        self.assertIn("NOT a merge review", body)
        self.assertFalse(any("/merge" in x[1] or "critical-review" in x[1]
                             for x in events if x[0] == "POST"))

    def test_stale_head_or_parent_blocks_before_spending(self):
        with patch.object(batch, "unchanged", return_value=False):
            with patch.object(batch.review, "api") as gh:
                with patch.object(batch.review, "vertex_request") as model:
                    with self.assertRaisesRegex(RuntimeError, "changed"):
                        batch.review_one(REPO, pr(), 0.5, 0.25, False)
        gh.assert_not_called()
        model.assert_not_called()

    def test_high_risk_budget_shortfall_fails_before_claim_or_paid_inference(self):
        with patch.object(batch, "unchanged", return_value=True):
            with patch.object(batch, "files_for_pr", return_value=[
                    {"filename": "codeguard/core.py", "patch": "+pass"}]):
                with patch.object(batch.review, "api") as gh:
                    with patch.object(batch.review, "vertex_request") as paid:
                        with self.assertRaisesRegex(RuntimeError, "required Gemini Pro audit"):
                            batch.review_one(REPO, pr(), 0.04, 0.04, False)
        gh.assert_not_called()
        paid.assert_not_called()

    def test_single_pro_budget_rejection_spends_nothing(self):
        with patch.object(batch, "unchanged", return_value=True):
            with patch.object(batch, "files_for_pr", return_value=[
                    {"filename": "docs/readme.md", "patch": "+pass"}]):
                with patch.object(batch.review, "api") as gh:
                    with patch.object(batch.review, "vertex_request") as model:
                        with self.assertRaisesRegex(RuntimeError, "Insufficient admission budget for required Gemini Pro"):
                            batch.review_one(REPO, pr(), 0.04, 0.04, False)
        model.assert_not_called()
        gh.assert_not_called()

    def test_run_processes_all_open_prs_in_shard_with_two_pr_cap(self):
        prs = [pr(i, sha=format(i, "040x")) for i in range(20, 30)]
        selected = []
        def fake_one(repo, item, remaining, per_pr, dry):
            selected.append(item["number"])
            return 0.1
        with patch.dict(os.environ, {
                "GITHUB_REPOSITORY": REPO,
                "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "schedule",
                "BATCH_SHARD_COUNT": "2", "BATCH_SHARD": "0",
                "BATCH_MAX_PRS": "2", "DRY_RUN": "false", "RETRY_PRIOR_BATCH_CLAIMS": "false"}):
            with patch.object(batch, "all_open_prs", return_value=prs):
                with patch.object(batch, "attempted", return_value=False):
                    with patch.object(batch, "review_one", side_effect=fake_one):
                        batch.run()
        self.assertEqual(selected, [20, 22])

    def test_prepaid_claim_comment_blocks_repeat_even_without_status(self):
        claim = batch.COST_CLAIM_MARKER.format(pr=22, sha=SHA)
        with patch.object(batch.review, "comments", return_value=[{"user": {"login": "github-actions[bot]", "id": 41898282}, "body": claim}]):
            with patch.object(batch.review, "inference_attempted") as status:
                self.assertTrue(batch.attempted(REPO, pr()))
        status.assert_not_called()


    def test_audit_job_has_write_permissions_for_pr_conversation_comments(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    '.github/workflows/vertex-batch-review.yml').read_text()
        self.assertIn('      issues: write\n', workflow)
        self.assertIn('      pull-requests: write\n', workflow)
        self.assertIn("      BATCH_MAX_PRS: '2'", workflow)

    def test_failed_claim_never_calls_paid_model(self):
        with patch.object(batch, "unchanged", return_value=True):
            with patch.object(batch, "files_for_pr", return_value=[
                    {"filename": "codeguard/core.py", "patch": "+pass"}]):
                with patch.object(batch.review, "api", side_effect=RuntimeError("HTTP 403")):
                    with patch.object(batch.review, "vertex_request") as paid:
                        with self.assertRaisesRegex(RuntimeError, "403"):
                            batch.review_one(REPO, pr(), 0.5, 0.25, False)
        paid.assert_not_called()

    def test_failed_claim_consumes_one_of_two_shard_slots(self):
        prs = [pr(i, sha=format(i, "040x")) for i in range(20, 40)]
        seen = []
        def failing_one(repo, item, remaining, per_pr, dry):
            seen.append(item["number"])
            raise RuntimeError("claim rejected")
        with patch.dict(os.environ, {
                "GITHUB_REPOSITORY": REPO, "GITHUB_REF": "refs/heads/main",
                "GITHUB_EVENT_NAME": "schedule", "BATCH_SHARD_COUNT": "2",
                "BATCH_SHARD": "0", "BATCH_MAX_PRS": "2", "DRY_RUN": "false", "RETRY_PRIOR_BATCH_CLAIMS": "false"}):
            with patch.object(batch, "all_open_prs", return_value=prs):
                with patch.object(batch, "attempted", return_value=False):
                    with patch.object(batch, "review_one", side_effect=failing_one):
                        with self.assertRaisesRegex(RuntimeError, "2 PRs"):
                            batch.run()
        self.assertEqual(seen, [20, 22])

    def test_pr_validation_does_not_share_paid_review_concurrency(self):
        root = Path(__file__).resolve().parents[1]
        reviewer = (root / ".github/workflows/vertex-pr-review.yml").read_text()
        batch = (root / ".github/workflows/vertex-batch-review.yml").read_text()
        # PR validation belongs to dedicated queues; it must not displace
        # the checks required by the real release gate.
        self.assertIn("klyvex-reviewer-validation-pr-{0}", reviewer)
        self.assertIn("klyvex-batch-validation-pr-{0}", batch)
        for workflow in (reviewer, batch):
            self.assertIn("github.event_name == 'pull_request'", workflow)
            self.assertIn("|| 'klyvex-vertex-advisory-review'", workflow)
        # Reviewer validation may cancel obsolete PR runs; advisory and
        # batch review paths remain non-cancellable.
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", reviewer)
        self.assertIn("cancel-in-progress: false", batch)

    def test_manual_recovery_flag_isolated_from_offline_unit_tests(self):
        workflow = (Path(__file__).resolve().parents[1] /
                    ".github/workflows/vertex-batch-review.yml").read_text()
        job_env = workflow.split("\n    env:\n", 1)[1].split("\n    steps:\n", 1)[0]
        self.assertNotIn("RETRY_PRIOR_BATCH_CLAIMS", job_env)
        audit_step = workflow.split(
            "      - name: Audit this shard of open and draft PRs (NEVER merge)\n", 1
        )[1]
        self.assertIn("        env:\n", audit_step)
        self.assertIn("          RETRY_PRIOR_BATCH_CLAIMS: ", audit_step)
        self.assertIn("inputs.retry_prior_batch_claims", audit_step)
        self.assertEqual(workflow.count("RETRY_PRIOR_BATCH_CLAIMS:"), 1)

    def test_legacy_recovery_only_for_pre_cutoff_batch_statuses(self):
        old = [{'context': batch.review.COST_GUARD_CONTEXT,
                'description': 'PR #22 base ' + BASE,
                'creator': {'login': 'github-actions[bot]', 'id': 41898282},
                'created_at': '2026-11-07T10:08:31Z'}]
        with patch.object(batch.review, 'api', return_value=old):
            self.assertTrue(batch.historical_legacy_status_only(REPO, 22, SHA))
        newer = [{'context': batch.review.COST_GUARD_CONTEXT,
                  'description': 'PR #22 base ' + BASE,
                  'creator': {'login': 'github-actions[bot]', 'id': 41898282},
                  'created_at': '2026-11-07T11:32:31Z'}]
        with patch.object(batch.review, 'api', return_value=old + newer):
            self.assertFalse(batch.historical_legacy_status_only(REPO, 22, SHA))
        with patch.object(batch.review, 'api', return_value=[{
                'context': batch.review.COST_GUARD_CONTEXT,
                'description': 'PR #22 base ' + BASE}]):
            self.assertFalse(batch.historical_legacy_status_only(REPO, 22, SHA))

    def test_untrusted_marker_cannot_block_audit_or_claim_it_complete(self):
        for body in (batch.COST_CLAIM_MARKER.format(pr=22, sha=SHA),
                     batch.review.marker(SHA),
                     batch.audit_marker(22, SHA, BASE)):
            forged = {'user': {'login': 'attacker'}, 'body': body}
            with patch.object(batch.review, 'comments', return_value=[forged]):
                with patch.object(batch.review, 'inference_attempted', return_value=False):
                    self.assertFalse(batch.attempted(REPO, pr()))
        forged['user'] = {'login': 'github-actions[bot]', 'id': 41898282}
        with patch.object(batch.review, 'comments', return_value=[forged]):
            with patch.object(batch.review, 'inference_attempted') as guard:
                self.assertTrue(batch.attempted(REPO, pr()))
        guard.assert_not_called()

    def test_untrusted_status_cannot_enable_legacy_recovery(self):
        forged = [{'context': batch.review.COST_GUARD_CONTEXT,
                   'description': 'PR #22 base ' + BASE,
                   'creator': {'login': 'attacker'},
                   'created_at': '2026-11-07T10:08:31Z'}]
        with patch.object(batch.review, 'api', return_value=forged):
            self.assertFalse(batch.historical_legacy_status_only(REPO, 22, SHA))

    def test_auto_legacy_recovery_never_overrides_durable_comment(self):
        with patch.object(batch.review, 'comments', return_value=[]):
            with patch.object(batch.review, 'inference_attempted', return_value=True):
                with patch.object(batch, 'historical_legacy_status_only', return_value=True):
                    self.assertFalse(batch.attempted(
                        REPO, pr(), auto_recover_legacy=True))
                    self.assertTrue(batch.attempted(REPO, pr()))
        old_claim = batch.COST_CLAIM_MARKER.format(pr=22, sha=SHA)
        with patch.object(batch.review, 'comments', return_value=[{'user': {'login': 'github-actions[bot]', 'id': 41898282}, 'body': old_claim}]):
            with patch.object(batch.review, 'inference_attempted') as cost:
                self.assertTrue(batch.attempted(
                    REPO, pr(), auto_recover_legacy=True))
        cost.assert_not_called()

    def test_legacy_auto_recovery_cannot_be_run_by_manual_dispatch(self):
        with patch.dict(os.environ, {
                'GITHUB_REPOSITORY': REPO, 'GITHUB_REF': 'refs/heads/main',
                'GITHUB_EVENT_NAME': 'workflow_dispatch',
                'AUTO_RECOVER_LEGACY_BATCH_CLAIMS': 'true'}):
            with patch.object(batch, 'all_open_prs') as prs:
                with self.assertRaisesRegex(RuntimeError, 'trusted schedule'):
                    batch.run()
        prs.assert_not_called()

    def test_manual_backlog_audit_retains_maximum_twelve_per_wave(self):
        root = Path(__file__).resolve().parents[1]
        batch_yaml = (root / '.github/workflows/vertex-batch-review.yml').read_text()
        review_yaml = (root / '.github/workflows/vertex-pr-review.yml').read_text()
        self.assertNotIn("\n  schedule:", batch_yaml)
        self.assertIn("    if: github.event_name == 'workflow_dispatch'\n", batch_yaml)
        self.assertIn("    if: github.event_name == 'pull_request'\n", batch_yaml)
        self.assertEqual(batch_yaml.count('        if: inputs.dry_run != true\n'), 2)
        self.assertIn("cron: '7-57/10 * * * *'", review_yaml)
        self.assertIn("BATCH_MAX_PRS: '2'", batch_yaml)
        self.assertIn('shard: [0, 1, 2, 3, 4, 5]', batch_yaml)
        self.assertNotIn('KLYVEX_VERTEX_PHASE', batch_yaml + review_yaml)
        self.assertIn('workflow_run:', review_yaml)
        self.assertIn('Klyvex comprehensive validation', review_yaml)
        job_env = batch_yaml.split('\n    env:\n', 1)[1].split('\n    steps:\n', 1)[0]
        self.assertNotIn('AUTO_RECOVER_LEGACY_BATCH_CLAIMS', job_env)
        self.assertIn("AUTO_RECOVER_LEGACY_BATCH_CLAIMS: 'false'", batch_yaml)
        # No automatic path may retry an old billed status-only claim.
        self.assertNotIn("github.event_name == 'schedule' && 'true'", batch_yaml)

    def test_untrusted_branch_cannot_audit(self):
        with patch.dict(os.environ, {
                "GITHUB_REPOSITORY": REPO, "GITHUB_REF": "refs/pull/22/merge",
                "GITHUB_EVENT_NAME": "pull_request"}):
            with patch.object(batch.review, "vertex_request") as paid:
                with self.assertRaisesRegex(RuntimeError, "Trusted-main"):
                    batch.run()
        paid.assert_not_called()


if __name__ == "__main__":
    unittest.main()
