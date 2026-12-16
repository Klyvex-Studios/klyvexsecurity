# Comprehensive security QA, failure triage and controlled merges

The Klyvex model is integrated incrementally. Automated tests are necessary but
**not proof** that a security detector is accurate on real-world applications.
CodeGuard rules still need authorized safe/vulnerable fixtures, false-positive
measurement, redaction verification and full-stack integration tests.

## Independent validation

The read-only .github/workflows/comprehensive-validation.yml runs:

- Python 3.11 and 3.13 compilation, Ruff fatal/error-class static lint,
  dependency consistency, relevant Python regression suites and CodeGuard CLI
  scan/CI smoke tests **when CodeGuard is implemented on that branch**.
- Shared JSON schema and representative example validation.
- Node JavaScript syntax, lockfile-based reproducible installation, high-severity
  npm advisory checks, and package test scripts where available.
- PHP syntax, locked dependency setup and PHPUnit where configured.
- High-risk tracked credential-file *name* checks without displaying secret
  values. The scanner makes no claim to replace a full secret scanner.
- Offline zizmor GitHub Actions workflow security checks at high severity and
  confidence. All third-party actions in these workflows use pinned SHAs.
- Self-tests for the quality runner.

A component absent from a PR head is recorded as **not applicable**, not
"tested and clean". A present Node/PHP backend without runnable regression
tests is a failure requiring the implementer to add tests or explicitly
remove/justify that component; it must never be silently treated as coverage.

The workflow uses a read-only token and must not access production credentials,
endpoints, datasets or customer environments. Run live security scans only
against systems and datasets with explicit authorization.

## Failure reporting and repair

After the validator completes, the trusted-default-branch
.github/workflows/comprehensive-pr-reporter.yml correlates the workflow run
with the *exact* current head SHA of a same-repository open PR. It makes no
checkout of PR code, uses no downloaded artifacts as scripts, and posts/updates
one comment containing:

- failed/incomplete job and step names;
- a GitHub Actions run link (where maintainers can inspect restricted logs);
- an explicit "fix and rerun" signal on failure.

Test-specific GitHub annotations are emitted by the Python runner. The
reporter intentionally does not paste raw logs, source text, credentials,
requests or telemetry into PR comments. Report comments are never approvals.

The connected hourly Klyvex Build Queue should inspect the linked failing
job logs, reproduce each failure, patch the *correct* PR branch, rerun tests,
and update its exact-head CI ledger. It must wait for the Copilot result of
each specific head or use an independent audit when Copilot is out of quota.

## Merge sequencing authorized by the operator

The operator has authorized **conditional one-at-a-time merges**, but these
checks must all be verified *before each merge*:

1. PR remains open, changes are within scope, and the exact current head SHA
   has a successful **applicable** comprehensive CI run; no missing,
   cancelled or failing mandatory checks.
2. Relevant CodeGuard CLI and runtime tests, workflow-security lint and
   dependency/advisory checks passed at that same head, including merge
   integration tests where applicable. A "skip" is not a pass.
3. No unaddressed high-severity security findings, unresolved review threads,
   or an outstanding critical-review check. If Copilot is unavailable, use
   independent review of the diff and never fake or bypass a required gate.
4. The PR targets the correct base; for a stacked branch, integrate its parent
   **first**, then revalidate the child against its updated target.
5. Fetch the latest PR status and head SHA immediately before merging; use
   GitHub's expected-head-SHA merge guard. Never force merge, disable branch
   protection, or suppress a failing security signal.

The existing build stack has more than 100 PRs. This workflow deliberately
does **not** merge PRs by itself: report generation and untrusted test
execution must not possess merge privileges. The scheduler/maintainer is the
merge orchestrator, enforcing the above gates and preserving an audit trail.

Successful automated CI is a precondition for integration, not a claim of
production readiness. Physical/model field testing, controlled deployments,
false-positive benchmarking and user-reported defects remain part of later
validation; issues found there become new fixes and regression tests.

## Activation

New workflow files must first be reviewed and integrated into the default
branch. Before that, GitHub cannot run this *new* default-branch reporter on
every open PR. Stacked PRs whose base branches predate the workflow may need
an explicit up-to-date integration/CI run; no old check is retroactively
counted as valid.

For failed jobs, open the run link in the PR quality comment and inspect job
logs. Never interpret a successful *review request* as an actual completed
Copilot review.
