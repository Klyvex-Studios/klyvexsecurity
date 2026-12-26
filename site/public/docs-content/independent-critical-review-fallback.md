# Critical review without Copilot quota

Klyvex CodeGuard PRs have a critical-review gate. A successfully completed
Python/Node/PHP test suite is **not** a substitute for an independent security
review of changed code. When Copilot's quota is exhausted, the protected
alternative is a **real GitHub approval by a different repository collaborator**.

## Prerequisites

1. A repository administrator invites an independent reviewer with at least
   **Write** permission and the reviewer accepts the invitation. At the
   November 6 checkpoint, GitHub reported that `Ifeoyewole` did **not**
   have collaborator permission on `Klyvex-Studios/klyvexsecurity`.
2. Reviewer must be different from the PR author and must independently read
   the proposed code, the relevant tests, security findings and diff.
3. Relevant CodeGuard, Python 3.11/3.13, dependency and GitHub Actions
   security checks must pass at the **exact latest PR commit**.
4. All review threads must be resolved. The PR must be open, ready for review,
   same-repository, and targeting the default branch. Stacked child branches
   stay unmerged until their immediate parent is safely integrated.

## Approval workflow

The reviewer submits an actual GitHub **Approve** review on the current head.
After this independent human-review workflow exists on `main`, the
`Klyvex independent human critical-review fallback` Action verifies:

- review state APPROVED (not COMMENTED or DISMISSED);
- exact-head commit identity;
- reviewer is not the author or a bot and has Write/Maintain/Admin permission;
- required backend and workflow-security CI has completed successfully;
- applicable CodeGuard CLI checks have completed successfully;
- no unresolved GitHub review threads;
- a current `klyvex/critical-review` status already exists.

Only then does it set the existing `klyvex/critical-review` status to
**success**, with an explicit independent-human description, and leave a
single GitHub comment documenting the evidence. This is **not** a forged
Copilot review, a CI-only self-approval, or proof of field/model readiness.
Dismissal of the review revokes the human-only success unless another
qualified approval remains.

If tests had not completed before a genuine approval, use
Actions -> Klyvex independent human critical-review fallback -> Run workflow
-> pr_number, after tests pass. This only rechecks existing approval; it never
creates an approval or waives missing checks.

## During quota exhaustion

Until quota becomes available, the critical workflow does **not** issue
automatic Copilot requests unless repository Actions variable
`KLYVEX_AUTOMATED_COPILOT_REQUESTS=true` is explicitly configured.
The critical-review status remains pending while waiting for real review.
The batch sweep uses separate opt-in controls. Do not enable either solely
to work around a missing independent reviewer.

## Bootstrap

The new human fallback itself cannot clear an older pending gate **until its
workflow has been safely integrated onto the default branch**. It must first
receive its own authentic independent security assessment and all applicable
CI checks. Administrators must obey their actual branch-protection rules and
cannot bypass a required check, spoof a status, or self-approve. After this
workflow is integrated, it can process later CodeGuard PRs.

A successful review and merge of one parent is followed by a new exact-head
integration validation of the next child. The remaining stacked PRs are
not all safe to merge simultaneously. Live deployment and human field testing
remain separate post-integration responsibilities.
