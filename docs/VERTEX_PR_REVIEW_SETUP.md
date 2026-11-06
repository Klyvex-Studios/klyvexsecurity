# Klyvex Vertex AI PR reviewer — safe deployment checklist

This is a **read-only AI inspection** of GitHub pull-request diffs. It optionally
posts a summary as a GitHub **issue comment**; it never creates an approving
GitHub review, custom required-status success or merge. A private-code diff is
sent to Vertex AI after bounded input extraction/redaction. Verify Google's
regional processing, data governance, billing and availability policies before
switching from dry-run to paid requests.

## Models and budget

- First pass: `gemini-3-flash-preview` (currently $0.50/M input, $3/M output).
- Escalation: `gemini-3.1-pro-preview` ($2/M input, $12/M output up to
  200K input tokens). Used for CodeGuard/security/CI paths or high-risk Flash
  findings. Both preview model IDs may change; verify availability in Vertex.
- Up to 65K characters of sanitized patch, 10K per file, 100 files inspected,
  with omitted/truncated coverage explicitly reported. This is **not** a full
  codebase review or a guarantee of secret removal.
- At most **one PR per scheduled run** and at most one Flash + one Pro model
  request. The admission estimate defaults to $0.25 per run; this is NOT a
  billing guarantee, account quota or daily cap. Google Cloud Budgets send
  alerts; they are not automatically hard spending caps.
- The schedule is hourly but **OFF until** the repository variable
  `KLYVEX_VERTEX_REVIEW_ENABLED=true` is configured. The manual workflow
  defaults to dry-run, which does not call Vertex or post comments.

## One-time Google Cloud setup (Cloud Shell)

The commands below use a single-purpose service account and GitHub OIDC. Replace
`YOUR_PROJECT_ID` with your actual GCP project ID; do not post credentials in
GitHub comments. Run after deciding that third-party AI processing of source
code is acceptable under your project's privacy and intellectual-property
requirements.

```bash
export PROJECT_ID='YOUR_PROJECT_ID'
export REPO='Klyvex-Studios/klyvexsecurity'
gcloud config set project "$PROJECT_ID"
gcloud services enable aiplatform.googleapis.com iam.googleapis.com \
  iamcredentials.googleapis.com sts.googleapis.com

# Optional: link billing and verify preview model access in Vertex Model Garden.
gcloud iam service-accounts create klyvex-vertex-review \
  --display-name='Klyvex PR AI review (advisory only)' \
  --project="$PROJECT_ID"
export SA="klyvex-vertex-review@${PROJECT_ID}.iam.gserviceaccount.com"
gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:$SA" --role='roles/aiplatform.user'

gcloud iam workload-identity-pools create klyvex-gh \
  --project="$PROJECT_ID" --location=global \
  --display-name='Klyvex GitHub trust'
export PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"
gcloud iam workload-identity-pools providers create-oidc klyvex-main \
  --project="$PROJECT_ID" --location=global \
  --workload-identity-pool=klyvex-gh \
  --display-name='Only Klyvex main workflow' \
  --issuer-uri='https://token.actions.githubusercontent.com' \
  --attribute-mapping='google.subject=assertion.sub,attribute.repository=assertion.repository,attribute.ref=assertion.ref' \
  --attribute-condition="assertion.repository == '${REPO}' && assertion.ref == 'refs/heads/main'"
gcloud iam service-accounts add-iam-policy-binding "$SA" \
  --project="$PROJECT_ID" --role='roles/iam.workloadIdentityUser' \
  --member="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/klyvex-gh/attribute.repository/${REPO}"
export WIF_PROVIDER="projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/klyvex-gh/providers/klyvex-main"
echo "Project: $PROJECT_ID"
echo "Workload provider: $WIF_PROVIDER"
echo "Service account: $SA"
```

For existing pools/accounts, use `gcloud ... describe` or re-use them rather than
recreating. IAM propagation can take several minutes. No JSON service-account
key needs to be created or saved to GitHub.

## GitHub setup

In **Klyvex-Studios/klyvexsecurity → Settings → Secrets and variables → Actions →
Variables**, set:

| Variable | Value |
|---|---|
| `KLYVEX_GCP_PROJECT_ID` | Your GCP project ID |
| `KLYVEX_GCP_WIF_PROVIDER` | The full `projects/NUMBER/.../providers/klyvex-main` name above |
| `KLYVEX_GCP_REVIEW_SERVICE_ACCOUNT` | The service-account email above |
| `KLYVEX_VERTEX_MAX_USD_PER_RUN` | `0.25` (default) |
| `KLYVEX_VERTEX_REVIEW_ENABLED` | Leave unset/false for pilot |

The workflow uses **repository variables**, not stored keys or passwords.
Enable actions to read/write PR issue comments using the job-scoped GitHub
token; the workflow itself requests `issues:write`. If organization policy
restricts tokens, an administrator must update permissions appropriately.

## Pilot and rollout

1. Merge the new reviewer PR only after its own independent security checks.
2. In **Actions → Klyvex Vertex AI advisory PR reviews → Run workflow**,
   choose **PR #22**, leave `dry_run=true`; inspect selection and admission
   budget from the run log. This needs no GCP authentication.
3. Confirm billing and preview model availability in the intended GCP project.
   Repeat with `dry_run=false` for #22; confirm one advisory PR comment and
   actual Vertex usage. A failed model call posts **no passing review**.
4. Independently validate any findings, then set
   `KLYVEX_VERTEX_REVIEW_ENABLED=true` to run one not-yet-reviewed PR SHA per
   hour. A new commit SHA is reviewed again; a previously reviewed SHA is
   skipped. Draft stacked PRs can receive an early **advisory** review, but
   final merge checks must use their eventual current parent/main base.
5. Disable the `KLYVEX_VERTEX_REVIEW_ENABLED` variable immediately if unexpected
   bills, leaked code, quota failures or bad reports occur.

### Known limitations and checks

- A bounded diff can miss bugs in surrounding code. Privacy filters are
  best-effort; do **not** commit actual secrets in the first place.
- The report comment is not an independent GitHub human approval. It does not
  change `klyvex/critical-review`, `audit-prs`, Copilot review status or the
  scheduled GitHub merge workflow.
- Preview model availability, regions, prices and Google Cloud promotional
  credit eligibility should be confirmed in the **actual** GCP billing account.
- `gemini-3.1-pro-preview` can have restricted capacity or unavailable quota;
  in that event the job fails closed and does not claim that both reviews ran.
- A GitHub comment for a reviewed exact SHA prevents duplicate charges in
  ordinary reruns, but a model call may have already been billed before a
  network error or cancelled run. Use Vertex quotas and monitoring too.
