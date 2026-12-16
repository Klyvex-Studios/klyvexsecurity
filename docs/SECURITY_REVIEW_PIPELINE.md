# Klyvex three-layer security review (November 2026)

## Mandatory order

1. **Semgrep CE**: a tokenless, read-only, pinned CLI executes local high-confidence
   static-analysis rules on the proposed PR revision. No Semgrep login, AppSec
   Platform subscription, source upload, or metrics. A scan error or ERROR-level
   finding fails the `Semgrep SAST` GitHub check.
2. **Klyvex CI / CodeGuard**: existing comprehensive Python 3.11/3.13,
   security lint, CodeGuard `klyvex scan` / `klyvex ci`, independent tests,
   and GitHub Actions lint run **only after Semgrep succeeds**.
3. **Gemini**: trusted-main batch diagnostics and exact-head/base release review
   may use GCP **only after independent exact-head checks pass**. The same
   check is revalidated before any final merge. All existing cost-claim/dedup,
   full-diff-coverage, findings, thread, parent-order, and budget protections
   still apply. A model-generated LOW verdict never substitutes for green CI.

## Safety and costs

- The Semgrep job uses only `contents: read`, has no service account, does not
  run `semgrep ci`, and deliberately disables metrics.
- Security-critical source findings block; test fixtures and explicitly
  vulnerable examples are excluded from these local rules.
- No GitHub check is fabricated from a comment or model response. If Semgrep
  has not run on an older open PR's exact head, that PR **waits**, not spends.
  A new synchronize event or a trusted exact-head CI run is required.
- The batch audit still scans bounded shards of the original PR backlog, but
  now skips any candidate without the free gates. This can delay initial
  diagnostics for stacked drafts; it does not waive the baseline-audit policy.
- Partial scans, failed CI, reviewer timeouts and unknown billed attempts
  continue to fail closed; no automatic paid retries or skipped approval.
- Existing repository branch-protection settings must be reviewed separately:
  the AI merge check in code is not a substitute for required GitHub rules.
- Semgrep Community Edition is an additional static-analysis layer; it is
  not full cross-file taint analysis, dependency/SCA coverage, or a guarantee
  that the repository is vulnerability-free.

## Maintenance

Expand and test `.semgrep/klyvex-security.yml` carefully to prevent
false-positive lockouts. Only add severity=ERROR rules after verifying against
current production source. Do not add secrets, Gemini credentials, or
`pull_request_target` source checkout to the Semgrep job.
