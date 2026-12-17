# SPDX-License-Identifier: MPL-2.0
"""Advisory-only Gemini audit of ALL open PRs, including draft stack children.

Runs against trusted main only. Never sets klyvex/critical-review, approves,
retargets or merges. Scans a bounded number per deterministic shard/run.
"""
from __future__ import annotations
import os
import re
import sys
import vertex_pr_review as review

AUDIT_MARKER = "<!-- klyvex-vertex-batch-audit:v1 pr={pr} sha={sha} base={base} -->"
PRO_TOKENS = 14336
COST_CLAIM_MARKER = "<!-- klyvex-vertex-batch-cost-claim:v1 pr={pr} sha={sha} -->"
# Specific previously failed, status-only batch sweep; never broaden this window.
LEGACY_STATUS_CUTOFF = "2026-11-07T10:20:00Z"


def bounded_int(name, default, lo, hi):
    try:
        v = int(os.environ.get(name, str(default)))
    except ValueError:
        raise RuntimeError(name + " must be an integer") from None
    if not lo <= v <= hi:
        raise RuntimeError(name + " outside configured bounds")
    return v


def bounded_budget(name, default, maximum):
    try:
        v = float(os.environ.get(name, str(default)))
    except ValueError:
        raise RuntimeError(name + " is not an amount") from None
    if not 0.01 <= v <= maximum:
        raise RuntimeError(name + " outside configured bounds")
    return v


def audit_marker(number, sha, base):
    if number < 1 or not re.fullmatch(r"[a-f0-9]{40}", sha) or not re.fullmatch(r"[a-f0-9]{40}", base):
        raise ValueError("Invalid PR audit identity")
    return AUDIT_MARKER.format(pr=number, sha=sha, base=base)


def all_open_prs(repo):
    collected = []
    for page in range(1, 11):
        part = review.api("GET", f"/repos/{repo}/pulls?state=open&per_page=100&page={page}")
        if not isinstance(part, list):
            raise RuntimeError("Incomplete open PR inventory")
        collected.extend(part)
        if len(collected) > 1000:
            raise RuntimeError("PR inventory exceeds review limit")
        if len(part) < 100:
            return sorted(collected, key=lambda pr: pr["number"])
    raise RuntimeError("Unbounded open PR inventory")


def eligible(pr, repo, shard, shard_count):
    n = pr.get("number")
    return (isinstance(n, int) and n > 0 and n % shard_count == shard
            and pr.get("state") == "open"
            and pr.get("head", {}).get("repo", {}).get("full_name", "").lower() == repo.lower()
            and bool(re.fullmatch(r"[a-f0-9]{40}", str(pr.get("head", {}).get("sha", ""))))
            and bool(re.fullmatch(r"[a-f0-9]{40}", str(pr.get("base", {}).get("sha", "")))))


def historical_legacy_status_only(repo, number, sha):
    """Recover only the known old failed sweep; never override a newer claim."""
    seen = False
    for page in range(1, 11):
        part = review.api("GET", f"/repos/{repo}/commits/{sha}/statuses?per_page=100&page={page}")
        if not isinstance(part, list):
            raise RuntimeError("Cannot verify prior paid claims")
        for status in part:
            if not isinstance(status, dict):
                raise RuntimeError("Malformed status history")
            if (status.get("context") != review.COST_GUARD_CONTEXT or
                    not str(status.get("description") or "").startswith(
                        f"PR #{number} base ")):
                continue
            # The known failed sweep was authored by GitHub Actions; reject
            # statuses from other actors even when the date/context match.
            actor = status.get("creator") or {}
            when = status.get("created_at")
            if (not isinstance(actor, dict) or
                    actor.get("login") != "github-actions[bot]" or
                    actor.get("id") != 41898282 or
                    not isinstance(when, str) or
                    not when.endswith("Z") or when >= LEGACY_STATUS_CUTOFF):
                return False
            seen = True
        if len(part) < 100:
            return seen
    raise RuntimeError("Cannot verify complete legacy claim history")


def attempted(repo, pr, *, allow_status_retry=False, auto_recover_legacy=False):
    n, sha, base = pr["number"], pr["head"]["sha"], pr["base"]["sha"]
    # Comment markers can only VETO additional spending, never authorize a merge.
    prior = review.comments(repo, n)
    claim = COST_CLAIM_MARKER.format(pr=n, sha=sha)
    if any(review.trusted_review_comment(c) and
           (claim in str(c.get("body", "")) or
            review.marker(sha) in str(c.get("body", "")) or
            audit_marker(n, sha, base) in str(c.get("body", "")))
           for c in prior):
        return True
    # Historical cost-claims prevent paying again after a crash or base change.
    prior_status_claim = review.inference_attempted(repo, n, sha)
    # Explicit trusted-main manual recovery may override an older status-only
    # claim. A durable comment claim/audit above is NEVER overridable.
    # The old request may have incurred billing; this mode is paid opt-in.
    if prior_status_claim and (allow_status_retry or (auto_recover_legacy and
                              historical_legacy_status_only(repo, n, sha))):
        return False
    return prior_status_claim


def files_for_pr(repo, number):
    files = []
    for page in range(1, 4):
        part = review.api("GET", f"/repos/{repo}/pulls/{number}/files?per_page=100&page={page}")
        if not isinstance(part, list):
            raise RuntimeError("Incomplete PR diff")
        files.extend(part)
        if len(part) < 100:
            return files
    raise RuntimeError("PR diff exceeds pagination limit")


def free_gates_pass(repo, pr):
    """No paid batch audit before exact-head Semgrep and Klyvex CI succeed.

    This is read-only GitHub metadata validation against the actual PR HEAD.
    No inference is requested and no PR code is executed in the privileged job.
    """
    from gemini_merge_gate import check_ci
    number = pr["number"]
    sha = pr["head"]["sha"]
    try:
        changed = tuple(item["filename"] for item in files_for_pr(repo, number))
        check_ci(review.api, repo, sha, changed)
    except (RuntimeError, KeyError, TypeError, ValueError) as exc:
        print(f"PR #{number}: waiting for free Semgrep + Klyvex CI: {str(exc)[:120]}")
        return False
    return True


def unchanged(repo, pr):
    now = review.api("GET", f"/repos/{repo}/pulls/{pr['number']}")
    return (now.get("state") == "open"
            and now.get("head", {}).get("sha") == pr["head"]["sha"]
            and now.get("base", {}).get("sha") == pr["base"]["sha"]
            and now.get("base", {}).get("ref") == pr["base"]["ref"]
            and now.get("draft") == pr.get("draft"))


def review_one(repo, pr, remaining, per_pr_limit, dry_run):
    """Return reserved estimated upper-bound USD, not actual billed USD."""
    number, sha, base = pr["number"], pr["head"]["sha"], pr["base"]["sha"]
    if not unchanged(repo, pr):
        raise RuntimeError("PR changed before review")
    files = files_for_pr(repo, number)
    patch = review.package_diff(files)
    # An advisory receipt must never silently certify an incomplete diff.
    # Reject before posting a cost claim or calling either paid model.
    if (patch.truncated or patch.omitted or
            len(files) != pr.get("changed_files", -1)):
        raise RuntimeError("Incomplete diagnostic diff; no paid review attempted")
    if not patch.text.strip():
        raise RuntimeError("No safe textual patch; manual review required")
    context = (f"Repository {repo}; PR #{number}; head {sha}; base commit {base}; "
               f"base branch {pr['base']['ref']}; draft={bool(pr.get('draft'))}.\n"
               "Diagnostic audit ONLY. No current-main CI or merge authorization is verified. "
               "Review this bounded sanitized patch against the *current PR parent*. "
               f"Partial coverage={patch.truncated}; omitted count={len(patch.omitted)}.\n\n"
               + patch.text)
    # One Gemini 3.1 Pro audit per PR/head. Reserve the complete single
    # request before persisting any cost claim or making a paid call.
    pro_cap = review.estimated_max_cost(len(context) + len(review.SYSTEM_PROMPT),
                                        review.PRO, PRO_TOKENS)
    reserved = pro_cap
    if reserved > min(remaining, per_pr_limit):
        raise RuntimeError("Insufficient admission budget for required Gemini Pro audit")
    print(f"PR #{number}: draft={bool(pr.get('draft'))}, base={base[:12]}, "
          f"partial={patch.truncated}, estimated reserved USD {reserved:.3f}")
    if dry_run:
        return reserved
    if not unchanged(repo, pr):
        raise RuntimeError("PR changed before paid request")
    # Persist claim BEFORE first paid inference; never a security pass.
    # Issue comments on PRs require issues:write AND pull-requests:write
    # for this repository's GitHub Actions token (403 with PR-read only).
    # A durable pre-inference comment is a spending veto, NEVER a status or approval.
    # If publication fails, no model request is made.
    review.api("POST", f"/repos/{repo}/issues/{number}/comments", {
        "body": (COST_CLAIM_MARKER.format(pr=number, sha=sha) +
                 "\nPaid audit inference reserved for this head; not an AI verdict, " +
                 "CI result, or merge authorization. Manual follow-up required " +
                 "if the audit fails after this claim.")
    })
    pro, used = review.vertex_request(review.PRO, context, PRO_TOKENS, patch.paths)
    assessments = [(review.PRO, pro)]
    charges = [used]
    skipped_pro = False
    if not unchanged(repo, pr):
        raise RuntimeError("PR changed during analysis; refusing stale finding publication")
    body = review.render(sha, pr, patch, assessments, charges, skipped_pro)
    body = body.replace(review.marker(sha), audit_marker(number, sha, base), 1)
    body = body.replace("### Vertex AI advisory PR review",
                        "### Stack-wide Gemini diagnostic audit (NOT a merge review)", 1)
    body += ("\n\n**Integration:** These findings apply ONLY to the head + parent "
             "shown above. Draft/stacked PRs remain unapproved. Exact-main CI, "
             "review-thread state, release verdict, and merge eligibility have NOT been checked.")
    review.api("POST", f"/repos/{repo}/issues/{number}/comments", {"body": body[:12500]})
    print(f"PR #{number}: posted findings, model count {len(assessments)}, "
          f"usage estimate USD {sum(charges):.4f}; NO merge/status approval.")
    return reserved


def run():
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise RuntimeError("Invalid repository name")
    if (os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("GITHUB_EVENT_NAME") not in {"schedule", "workflow_dispatch"}):
        raise RuntimeError("Trusted-main schedule or dispatch required")
    count = bounded_int("BATCH_SHARD_COUNT", 6, 1, 12)
    shard = bounded_int("BATCH_SHARD", 0, 0, count - 1)
    limit = bounded_int("BATCH_MAX_PRS", 2, 1, 3)
    per_pr = bounded_budget("MAX_ESTIMATED_USD", 0.25, 2.0)
    budget = bounded_budget("BATCH_MAX_ESTIMATED_USD", 0.50, 1.0)
    dry_run = os.environ.get("DRY_RUN", "true") == "true"
    allow_status_retry = os.environ.get("RETRY_PRIOR_BATCH_CLAIMS", "false") == "true"
    auto_recover_legacy = os.environ.get("AUTO_RECOVER_LEGACY_BATCH_CLAIMS", "false") == "true"
    if allow_status_retry and (os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
                               or os.environ.get("GITHUB_REF") != "refs/heads/main"):
        raise RuntimeError("Retry requires explicit trusted-main manual dispatch")
    if auto_recover_legacy and os.environ.get("GITHUB_EVENT_NAME") != "schedule":
        raise RuntimeError("Legacy automatic recovery requires trusted schedule")
    processed = 0
    reserved = 0.0
    errors = 0
    attempts = 0
    for pr in all_open_prs(repo):
        if attempts >= limit:
            break
        if not eligible(pr, repo, shard, count):
            continue
        try:
            if attempted(repo, pr, allow_status_retry=allow_status_retry,
                         auto_recover_legacy=auto_recover_legacy):
                continue
            if os.environ.get("KLYVEX_REQUIRE_FREE_GATES", "false") == "true":
                if not free_gates_pass(repo, pr):
                    continue  # No cost claim, GCP inference, or occupied paid slot.
            attempts += 1  # Failed claims also consume a slot: max 2 PRs/shard.
            amount = review_one(repo, pr, budget - reserved, per_pr, dry_run)
            reserved += amount
            processed += 1
        except (RuntimeError, ValueError, KeyError, TypeError) as exc:
            errors += 1
            print(f"PR #{pr.get('number')}: audit failed: {str(exc)[:160]}", file=sys.stderr)
    print(f"Shard {shard}/{count}: processed {processed}, "
          f"attempted {attempts}, reserved estimated USD {reserved:.3f}, errors {errors}; NO merges.")
    if errors:
        raise RuntimeError(f"{errors} PRs require manual audit follow-up")


if __name__ == "__main__":
    try:
        run()
    except (RuntimeError, ValueError, KeyError, TypeError) as exc:
        print("Batch Gemini review failed: " + str(exc)[:200], file=sys.stderr)
        raise SystemExit(1)
