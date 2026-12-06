"""Trusted-main deterministic release gate for a Gemini-assessed Klyvex PR.

The model cannot grant GitHub human approval. This module may write an honestly
labelled AI+CI commit status and merge, but only after fresh independent evidence.
PR source is never checked out or executed in the privileged job.
"""
from __future__ import annotations

import os
import re

BASE_CHECKS = (
    "Semgrep SAST",
    "Backend and security checks (Python 3.11)",
    "Backend and security checks (Python 3.13)",
    "GitHub Actions security lint",
    "Independent Python checks (3.11)",
    "Independent Python checks (3.13)",
    "Workflow security lint",
)
CLI_CHECKS = ("cli (3.11)", "cli (3.13)")
# The retired Copilot/human audit is quota-blocked, not a code/security test.
# Deliberately narrow: do NOT ignore any other failed CI jobs.
LEGACY_AUDIT = {"audit-prs"}
OPTIONAL_SKIPPED = {
    "request-review", "record-review-result", "manual-copilot-review-batch",
    "validate-review-sweep", "verify-independent-approval", "review",
}
CONTEXT = "klyvex/critical-review"
SHA = re.compile(r"[a-f0-9]{40}")


def latest_checks(checks: list[dict]) -> dict[str, dict]:
    latest = {}
    for item in checks:
        name = item.get("name", "")
        when = item.get("started_at") or item.get("created_at") or ""
        old = latest.get(name)
        if not old or when >= (old.get("started_at") or old.get("created_at") or ""):
            latest[name] = item
    return latest


def check_ci(api, repo: str, sha: str, changed_paths: tuple[str, ...]) -> tuple[str, ...]:
    """Enforce independent exact-head checks, not an untrusted comment or model claim."""
    response = api("GET", f"/repos/{repo}/commits/{sha}/check-runs?per_page=100")
    if not isinstance(response, dict) or response.get("total_count", 101) > 100:
        raise RuntimeError("Incomplete or excessive GitHub check-run evidence")
    runs = latest_checks(response.get("check_runs") or [])
    needed = list(BASE_CHECKS)
    if any(p.startswith(("codeguard/", "specification/")) or
           p in {"pyproject.toml", "scripts/validate_schemas.py"} for p in changed_paths):
        needed.extend(CLI_CHECKS)
    if any(p in {"scripts/vertex_pr_review.py", "tests/test_vertex_pr_review.py",
                 "scripts/gemini_merge_gate.py", "tests/test_gemini_merge_gate.py",
                 ".github/workflows/vertex-pr-review.yml",
                 "scripts/vertex_batch_review.py", "tests/test_vertex_batch_review.py",
                 ".github/workflows/vertex-batch-review.yml"} for p in changed_paths):
        # The existing reviewer workflow validates the new scanner offline.
        # A newly added workflow may not be registered until after merge;
        # do not fabricate a validate-batch check that cannot yet run.
        needed.append("validate-reviewer")
    missing = [n for n in needed if n not in runs]
    bad_required = [n for n in needed if n in runs and not (
        runs[n].get("status") == "completed" and runs[n].get("conclusion") == "success"
    )]
    if missing or bad_required:
        raise RuntimeError("Required exact-head CI missing/failed: " +
                           ", ".join((missing + bad_required)[:10]))
    other_failures = [
        n for n, c in runs.items()
        if n not in LEGACY_AUDIT
        and c.get("status") == "completed"
        and c.get("conclusion") in {"failure", "timed_out", "cancelled", "action_required"}
    ]
    if other_failures:
        raise RuntimeError("Other CI jobs failed: " + ", ".join(other_failures[:10]))
    # Skipped optional jobs are not evidence. Required jobs above must be success.
    return tuple(needed)


def unresolved_threads(api, repo: str, number: int) -> int:
    owner, name = repo.split("/", 1)
    cursor = None
    total = 0
    query = ("query($owner:String!,$repo:String!,$number:Int!,$cursor:String){"
             "repository(owner:$owner,name:$repo){pullRequest(number:$number){"
             "reviewThreads(first:100,after:$cursor){nodes{isResolved}"
             "pageInfo{hasNextPage endCursor}}}}}")
    for _ in range(10):
        result = api("POST", "/graphql", {"query": query, "variables": {
            "owner": owner, "repo": name, "number": number, "cursor": cursor}})
        if not isinstance(result, dict) or result.get("errors"):
            raise RuntimeError("Cannot verify review threads")
        threads = (((result.get("data") or {}).get("repository") or {})
                   .get("pullRequest") or {}).get("reviewThreads")
        if not isinstance(threads, dict) or not isinstance(threads.get("nodes"), list):
            raise RuntimeError("Incomplete GitHub review-thread evidence")
        total += sum(not item.get("isResolved", False) for item in threads["nodes"])
        page = threads.get("pageInfo") or {}
        if not page.get("hasNextPage"):
            return total
        cursor = page.get("endCursor")
        if not cursor:
            raise RuntimeError("Review threads have no next cursor")
    raise RuntimeError("Too many review threads to verify")


def check_pr(api, repo: str, number: int, sha: str, base_sha: str) -> dict:
    if not SHA.fullmatch(sha) or not SHA.fullmatch(base_sha):
        raise RuntimeError("Invalid head/base SHA")
    pr = api("GET", f"/repos/{repo}/pulls/{number}")
    if (pr.get("state") != "open" or pr.get("draft")
            or pr.get("head", {}).get("sha") != sha
            or pr.get("base", {}).get("sha") != base_sha
            or pr.get("base", {}).get("ref") != "main"
            or pr.get("head", {}).get("repo", {}).get("full_name", "").lower() != repo.lower()
            or pr.get("mergeable") is not True):
        raise RuntimeError("PR changed, is conflicted, is not first-stack/main, or is not ready")
    if unresolved_threads(api, repo, number):
        raise RuntimeError("Unresolved PR review threads remain")
    return pr


def gemini_verdict(patch, assessments: list[tuple[str, dict]], pro_required: bool,
                   complete_file_count: bool = True) -> tuple[bool, str]:
    if patch.truncated or patch.omitted or not complete_file_count:
        return False, "Gemini diff coverage was incomplete; no automatic merge"
    if not assessments:
        return False, "Gemini did not produce a review"
    if pro_required and not any("pro" in model.lower() for model, _ in assessments):
        return False, "Required Gemini Pro security escalation did not run"
    for model, result in assessments:
        findings = result.get("findings")
        if not isinstance(findings, list):
            return False, "Gemini assessment missing validated finding list"
        # Low-severity observations are retained, but do not block a merge
        # when the required Gemini Pro assessment classifies risk as low.
        # A medium/high/critical finding (even if risk was mislabeled low)
        # remains a hard blocker. Invalid/missing severities fail closed.
        if result.get("risk") != "low" or any(
            not isinstance(item, dict) or item.get("severity") != "low"
            for item in findings
        ):
            return False, "Gemini found actionable security risk in " + model
    return True, "Gemini low-risk assessments and verified CI; low-severity advisories retained"


def finalize(api, repo: str, number: int, sha: str, base_sha: str,
             paths: tuple[str, ...], patch, assessments: list[tuple[str, dict]],
             pro_required: bool, complete_file_count: bool) -> str:
    """Called only after real model inference in a trusted scheduled/manual main job."""
    if (os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("GITHUB_EVENT_NAME") not in {"schedule", "workflow_dispatch", "workflow_run"}
            or os.environ.get("DRY_RUN") == "true"):
        raise RuntimeError("Trusted-main non-dry-run context required")
    if (os.environ.get("GITHUB_EVENT_NAME") == "workflow_run" and
            os.environ.get("TRIGGERED_CI_PR_NUMBER") != str(number)):
        raise RuntimeError("Upstream CI PR identity mismatch")
    check_pr(api, repo, number, sha, base_sha)
    needed = check_ci(api, repo, sha, paths)
    verdict, reason = gemini_verdict(patch, assessments, pro_required, complete_file_count)
    state = "success" if verdict else "failure"
    api("POST", f"/repos/{repo}/statuses/{sha}", {
        "state": state, "context": CONTEXT,
        "description": ("Gemini AI + verified CI: " + ("pass" if verdict else "blocked"))[:140],
    })
    if not verdict:
        print("Gemini gate blocked PR #" + str(number) + ": " + reason)
        return "blocked"
    print("Gemini gate PASS for PR #" + str(number) + "; " +
          str(len(needed)) + " verified CI checks. AI status, NOT human approval.")
    if os.environ.get("KLYVEX_VERTEX_AUTOMERGE_ENABLED") != "true":
        return "approved-not-merged"
    # Recheck immediately before merging; never force merge or move refs.
    check_pr(api, repo, number, sha, base_sha)
    check_ci(api, repo, sha, paths)
    result = api("PUT", f"/repos/{repo}/pulls/{number}/merge", {
        "sha": sha, "merge_method": "merge",
        "commit_title": f"Merge Klyvex PR #{number} (Gemini AI + verified CI)",
    })
    if not isinstance(result, dict) or result.get("merged") is not True:
        raise RuntimeError("GitHub did not confirm the PR merge")
    print("Merged PR #" + str(number) + " at " + str(result.get("sha", ""))[:12])
    return "merged"
