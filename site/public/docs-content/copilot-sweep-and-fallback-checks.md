# Copilot review sweep and independent PR validation

This runbook covers the Klyvex CodeGuard stacked PRs and the independent
review workflow added in PR #119. It does **not** waive human/critical review.

## Workflows

1. `.github/workflows/request-critical-copilot-review.yml` retains the
   existing critical-path request and result gate. After the updated workflow
   is **manually reviewed and merged onto the default branch**, a scheduled
   job can discover every **open PR**, including drafts, every three hours,
   but stays **disabled** unless repository Actions variable
   `KLYVEX_COPILOT_SWEEP_ENABLED` is explicitly set to `true` **after a successful
   one-PR pilot**. When opted in, it requests at most **10 reviews per run**.
   A manual `workflow_dispatch` selects `all_open` or a numeric range and
   allows at most **20 PR numbers per selected range** and **20 review requests**;
   the manual default is **10 requests and dry-run**.
2. `.github/workflows/pr-independent-quality.yml` performs a read-only
   API audit on PR changes, every 12 hours, and on manual dispatch. It
   inspects the exact head SHAs, existing CodeGuard CLI check results,
   critical-review status, current-head Copilot result and stacked-base
   consistency. It **never checks out or executes untrusted PR content**,
   never requests reviews and never merges anything.
3. `.github/workflows/codeguard-cli-tests.yml` on the CodeGuard branch
   performs actual Python 3.11/3.13 tests and schema validation. PR #118
   adds Python compile checks, `pip check`, and targeted `ruff` static
   checks, independent of Copilot. These checks must pass on the exact
   relevant head/merge test before integration. They do not test the
   complete deployed model.

## Review eligibility and quota protection

- PRs are processed in ascending number order, regardless of GitHub's
  default one-page API limit.
- PRs with an in-flight Copilot reviewer or a completed Copilot review
  for their **current head SHA** are skipped.
- An existing recent request marker for the same head prevents duplicates
  for **24 hours**. Each actual request records one updated bot comment.
- When Copilot reports insufficient quota or review unavailability, that
  PR has a **7-day** retry cooldown. A new quota response anywhere in
  the inspected open stack activates a **24-hour global pause** for new
  requests, so the scheduler does not burn through quota.
- Quota pauses only **Copilot request submission**. CodeGuard CI,
  independent audits and the hourly ChatGPT build queue continue.
- A successful GitHub GraphQL response means **request submitted**,
  not review completed. The builder must inspect the resulting actual
  Copilot review and any unresolved threads before marking the
  automated-review step as assessed.
- The GraphQL request inherits the account/repository's **Lite** review
  setting; the workflow does not claim that its API selects a per-review
  effort level. A team/person entitlement may still be required for
  GitHub to accept a request.

## Manual activation

When the PR #119 changes are cleared by review and integrated onto
`main`, open **Actions → Klyvex critical PR review gate → Run workflow**,
select `all_open`, `max_requests=1` and `dry_run=true` for the pilot.
Then verify a real Copilot response to the next single dry-run-disabled
request before increasing manual request batches up to 20. Only **after**
reviewing that pilot and authorizing unattended submissions, set the GitHub
repository Actions variable `KLYVEX_COPILOT_SWEEP_ENABLED=true`. The scheduled
sweep then works through remaining eligible PRs in batches of 10; check
Actions job summaries for quota/backoff and gaps. Leaving the variable unset
means the schedule runs no write-capable job. No custom PAT is stored in this
workflow: it uses the scoped GitHub Actions token. If that identity is
not authorized to request Copilot, the job stops and reports the
authentication blocker; do not expose a secret to an untrusted ref.

## Merge/release gates

The following remain requirements **even with green CI and clean Copilot**:
human or critical security review, correct parent-before-child stacked
integration, authorized real-world false-positive measurement, and
integrated model tests reported by the model operator. No workflow or
hourly scheduler is authorized to merge, approve, close or release any PR.
Do not interpret missing checks as passes, or a green review-request job
as a successful security review.
