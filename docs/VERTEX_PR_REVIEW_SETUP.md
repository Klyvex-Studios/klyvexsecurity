# Klyvex solo-maintainer Gemini review and CI merge gate

The owner is Klyvex's sole maintainer. No third-party human approval is necessary under the requested project policy. A trusted GitHub Action validates CodeGuard, backend and security CI, then gets a genuine Vertex AI Gemini code assessment, and optionally merges. The AI verdict is not a human GitHub approval and the workflow must never forge one.

## Release sequence

1. CodeGuard CLI (when applicable), backend/security Python 3.11/3.13, independent Python checks, workflow security lint and other relevant CI run on the PR.
2. The trusted main-branch action independently re-fetches PR metadata and exact-head GitHub check runs. Missing or failed mandatory tests and unknown failing jobs block merging. The legacy audit-prs Copilot-quota job is explicitly excluded because its human-review gate is being retired; it is not a code test.
3. Gemini 3 Flash reviews the bounded sanitized diff and trusted CI evidence. Gemini 3.1 Pro must also inspect security-sensitive changes or elevated Flash findings.
4. Automatic merging requires complete diff coverage (no omitted, redacted or truncated files), zero model findings, low-risk results from all required models, green exact-head CI, zero unresolved review threads, an open conflict-free same-repository PR against main, and current head/base SHA checks.
5. A trusted workflow writes an accurately named Gemini AI + verified CI status in the existing critical-review context, then (when separately enabled) performs one normal guarded GitHub merge using the expected head SHA. It never impersonates or requests another human reviewer.
6. Parent-first stack only: merge #22, then retarget and revalidate #23, and repeat. Avoid repeatedly modifying valid commits merely because Copilot lacks review quota.

The old Copilot status writers are disabled when the new reviewer is enabled. Gemini's assessment does not waive tests or model correctness requirements.

## Safety, billing and scope

The user will perform alpha testing once the model is complete; green source-level checks are not proof of physical performance or production readiness. Convert later alpha bug reports into regression tests. The privileged job checks out trusted main only and treats PR contents as untrusted data.

A model review can miss a bug. Incomplete coverage blocks automerge. Do not auto-dismiss findings, fabricate passing statuses, change branch protections, or force merge. The per-run price estimate is not a hard Google Cloud spending cap. GitHub merges made with GITHUB_TOKEN generally do not trigger follow-on workflows; the queue must ensure the next stacked PR gets fresh CI.

## GitHub variables

Set the following in Klyvex-Studios/klyvexsecurity -> Settings -> Secrets and variables -> Actions -> Variables:

| Variable | Value |
|---|---|
| KLYVEX_GCP_PROJECT_ID | joint-inspection-510310 |
| KLYVEX_GCP_WIF_PROVIDER | projects/567370443508/locations/global/workloadIdentityPools/klyvex-gh/providers/klyvex-main |
| KLYVEX_GCP_REVIEW_SERVICE_ACCOUNT | klyvex-vertex-review@joint-inspection-510310.iam.gserviceaccount.com |
| KLYVEX_VERTEX_MAX_USD_PER_RUN | 0.25 |
| KLYVEX_VERTEX_REVIEW_ENABLED | false until scheduling approved |
| KLYVEX_VERTEX_AUTOMERGE_ENABLED | false until paid pilot approved |

The Google Cloud project and its service account/provider were configured by the user. The trusted GitHub provider is restricted to this repository and the reviewer workflow on main. No JSON service-account key is required.

## First deployment

1. Merge the bootstrap reviewer PR only after its current commit passes all genuine CI tests and the security architecture has been assessed. Manual dispatch cannot run until the workflow is on main.
2. Run the workflow manually for PR #22 with dry_run=true; this does not request Gemini or merge.
3. Run a single manual paid pilot with dry_run=false, leaving AUTOMERGE_ENABLED=false. Inspect the independent CI result, model output, GCP authentication and actual spend.
4. Address any real security findings. Only after pilot success, set both VERTEX_REVIEW_ENABLED and VERTEX_AUTOMERGE_ENABLED to true to allow a serial hourly merge queue.
5. Each later merge rechecks the exact current PR. A failed test, critical finding or API error is a blocker, not a reason to spoof approvals.

## Troubleshooting

If Gemini is unavailable, a model request fails, required Pro escalation is skipped, or CI evidence is missing, the merge must not happen. On 403 from GitHub, check job-scoped token permissions rather than using long-lived broad credentials. On 403 from Google, verify the OIDC provider and service-account permissions. Copilot quota failures from the retired audit-prs job are not security findings.
