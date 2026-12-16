# CodeGuard Git ignore-policy advisory (Issue #5 checkpoint)

This bounded addition introduces `KLY-GIT-002` for local Git repositories.
It is a **low-severity, possible-confidence advisory**, not proof that
a credential is present or that a repository has been compromised.

## Rule behavior

- In `scan` and `ci`, check whether the repository's effective local Git
  ignore rules exclude eight fixed representative environment-file paths (four root and four nested).
- Uses `git check-ignore --no-index --verbose` so already-tracked files do
  not mask missing policy coverage. No shell, network, hooks, source reads,
  or secret contents are required.
- Deliberately disables the user-level global excludes file when probing;
  a team policy must work without a developer's personal Git configuration.
  Only index-tracked `.gitignore` matches count as portable project policy; `.git/info/exclude`
  is machine-local and cannot establish shared coverage.
- Emits at most one finding, containing only a count of uncovered probes.
  Neither probe names nor local repository paths appear in the finding.
- The rule is not invoked in `staged` mode because it evaluates repository
  policy rather than the staged index snapshot.
- The default CI policy threshold remains high; this low-severity advisory
  does not cause the default `klyvex ci` command to fail.

## Acceptance and limitations

Synthetic tests cover no ignore policy, partial ignore policy, full ignore
policy, explicit negation precedence, personal-excludes isolation, stable
low-severity reporting and staged-mode isolation. Validate
with `python -m unittest discover -s codeguard/tests -v` on Python 3.11
and 3.13, plus shared schema validation.

This rule intentionally checks only representative environment-file
coverage, not every sensitive extension, nested directory layout, deployment
artifact, or arbitrary ignore-policy exception. Git ignore rules also do
not retroactively untrack already-committed files. The scanner does not
read Git object contents or search Git history.

The fixtures are not a measured real-world false-positive rate. Before
claiming Issue #5 complete, evaluate real authorized repositories and add
content-based secret detection, sensitive-data fixtures, and other
deployment-artifact checks. Do not close Issue #5 on this checkpoint.

Note: machine-local `.git/info/exclude` and global excludes cannot establish
project policy. An untracked `.gitignore` does not establish portable coverage:
the advisory verifies index membership for the two fixed policy locations.
Staged policy files count because they will be shared when committed. This
is not a commit-history audit; unstaged changes to a tracked `.gitignore`
are conservatively excluded as evidence of shared policy until staged.

## Verified CI checkpoint

GitHub Actions run `39494687114` completed its Python 3.11 and 3.13 jobs
successfully on code commit `bc72a3d65d0837636bbee279b2263b786f1c53f3`.
Both jobs passed schema validation, CodeGuard unit tests, and CLI entry-point
checks. This does not substitute for review or upstream PR merges.

## Pull request and current acceptance checkpoint

- Stacked PR: #19, targeting the open PR #18 branch; PR #18 itself
  depends on open PR #17. These are not independently merge-ready.
- Head `ef65dfde83c7ebb505001add9f12263bb4e03191` passed GitHub
  Actions run `39501856208` on Python 3.11 and Python 3.13.
  Both jobs completed schema validation, unit tests and CLI entry-point
  checks successfully.
- Human review remains pending; the automated critical-review status is
  pending because Copilot review quota has been exhausted.
- This PR is only a partial Issue #5 checkpoint and must not close #5.

The GitHub connector rejected attempts to update the PR description or
post an acceptance comment; this in-repository note preserves the results
for reviewers. The latest documentation-only commit requires its own CI
verification before a final green-head claim can be made.


## Local suffix coverage extension (2026-10-25; stacked checkpoint)

The fixed synthetic probes now cover `.env`, `.env.production`,
`.env.local` and `.env.production.local`. Exact ignore entries for
the first two names do **not** imply coverage of local overrides; Git's
actual `check-ignore --no-index` result is authoritative, including
later `!` negations. This remains a single low-severity, possible-confidence
advisory with only counts in findings. It does not enumerate files, inspect
secrets, or claim the presence of an exposed credential.

Regression fixtures assert partial coverage, glob coverage, explicit
negations, per-run determinism, personal-global-ignore isolation, CLI
scan/ci/staged boundaries, and redaction of all four synthetic probe names.
The local Git command behavior was checked for all four probes against no
policy, exact-name policy, glob policy and negated glob policy. Full Python
3.11/3.13 CI results must be confirmed on the new branch head.

This is a **partial** Issue #5 improvement stacked after PR #65; it does
not close #5 or bypass the upstream human-review and merge gates.

## Nested environment-file path acceptance (2026-10-25)

The same fixed synthetic probe set now includes `app/.env` and
`app/.env.production.local` alongside the four root-level names. This
addresses a concrete false-negative: a root-anchored `/.env*` rule covers
root environment files but **does not** protect nested application files.
The probes do not enumerate actual project paths or read file contents;
`app/` is a representative synthetic path, not a discovery result.

A synthetic Git fixture confirms that root-anchored policy leaves exactly
two of six probes uncovered; an explicit nested rule covers them, while
an explicit nested negation again produces one uncovered probe. Findings
remain a single low-severity, possible-confidence advisory containing only
counts. No path, filename or secret value is included in output. This is
representative coverage, not proof that every nested path is protected.

Validation: `python -m unittest discover -s codeguard/tests -v` and
shared schema/CLI checks in GitHub Actions for Python 3.11 and 3.13.
This is still partial Issue #5 work, stacked on PR #65 and earlier PRs;
owner review and upstream merges remain required.


## Complete root/nested environment-name matrix (2026-10-25)

The fixed synthetic probes now test the same four names at both the
repository root and under a representative `app/` directory: `.env`,
`.env.production`, `.env.local`, and `.env.production.local`.
This closes the partial nested-name matrix gap without enumerating real
project paths or reading any file contents. The scanner still emits one
low-severity, possible-confidence advisory with counts only, and it remains
excluded from staged mode. Coverage is representative, not exhaustive.

Synthetic Git integration verifies: no policy (8 uncovered), exact
`.env` policy (6 uncovered), glob policy (0), explicit local-override
negations (4), root-only `/.env*` policy (4 nested uncovered), and a
nested `app/.gitignore` rule with a scoped negation (1 uncovered).
Regression tests assert deterministic output, CLI mode isolation and
absence of probe names in JSON findings. These are local Git-policy
observations, not evidence of leaked credentials. This remains partial
Issue #5 work on PR #66, stacked on PR #65 and earlier dependencies;
upstream merges and owner review remain required.


## Machine-local exclusion isolation (2026-10-25)

A machine-local `.git/info/exclude` entry could previously suppress this
advisory even when no project `.gitignore` protected the same filename.
The scanner now uses bounded Git verbose metadata internally to distinguish
the winning ignore source and explicit `!` negations. Only an effective
`.gitignore` match counts as project coverage. Global excludes remain
disabled. The Git output is parsed in memory, never surfaced in findings or
errors, and malformed/oversized output fails with a sanitized error.

Synthetic regressions cover an info/exclude-only repository (8/8 uncovered),
an added project `.gitignore` (0/8 uncovered), and a project negation (2/8
uncovered), plus malformed and oversized Git metadata. This does not claim
that an untracked `.gitignore` is shared or that every possible directory
layout is covered. PR #66 remains a partial Issue #5 checkpoint stacked
on PR #65 and its predecessors; no issue closure or merge is authorized.

## Bounded Git verbose-output reader (2026-10-25)

The prior Git check-ignore verbose call used a capture-all subprocess helper
and rejected output above 4 KiB only **after** it had been buffered. A
malformed or hostile local ignore pattern could therefore consume excess
memory before the check. The scanner now reads at most 4,097 bytes (the
4,096-byte limit plus one overflow byte) directly from the subprocess pipe,
uses the shared 10-second Git timeout, and terminates the child on overflow,
timeout, or error. Git stderr and patterns remain private. Synthetic
regressions verify the bounded read size and sanitized spawn failures;
existing local Git integration fixtures verify unchanged advisory behavior.

This is a scoped hardening checkpoint on PR #66, still partial Issue #5.
The reader does not prove a repository is free of credentials, and the PR
remains dependent on #65 and all earlier stacked branches.


## Tracked ignore-policy provenance (2026-10-25)

A local, untracked `.gitignore` could previously make the advisory report
full coverage despite the rules not being shared in the Git index. The
scanner now reads only the index membership of the two fixed candidate
policy files (`.gitignore` and `app/.gitignore`) using a bounded,
local `git ls-files -z` call. A matching rule counts only when its
`.gitignore` source is index-tracked. Personal/global and info/exclude
sources still cannot satisfy team coverage. No project file contents or
private paths are read or emitted. Malformed Git output fails closed.

Synthetic regression verifies that a working-tree-only `.gitignore` leaves
all eight probes uncovered, while staging that policy restores coverage.
Existing root/nested/negation fixtures stage their synthetic policy files
before asserting coverage. This is a partial Issue #5 acceptance correction
on stacked PR #66; it does not establish a measured false-positive rate or
make the stack independently merge-ready.


## Unstaged policy edit isolation (2026-10-25)

Git's verbose ignore check reads working-tree rules, but the previous
index-membership check did not distinguish staged policy from unstaged
local edits. A developer could stage a partial `.gitignore` and then
modify the working copy to `.env*`, making the advisory incorrectly
report full coverage. The scanner now uses a silent, bounded, local
`git diff --quiet --no-ext-diff` check for each of the two fixed policy
sources. A tracked source with unstaged differences is not accepted as
portable evidence; staged changes with a clean working tree still count.
The check does not print diff contents or expose filenames in findings.

Synthetic root and nested Git fixtures verify that unstaged additions
cannot mask shared-policy gaps and that staging those additions restores
coverage. This conservative behavior can over-report uncovered probes
when a tracked policy is locally edited; it does not inspect Git history
or prove that ignored secrets are absent. This remains partial Issue #5
work on PR #66, dependent on PR #65 and its upstream stack.

## Git index flag provenance hardening (2026-10-25)

Git index flags such as `assume-unchanged` and `skip-worktree` can make
`git diff --quiet` report a tracked `.gitignore` as unchanged even when its
working-tree contents have been modified locally. Because `git check-ignore`
reads the working-tree rules, such hidden edits could previously mask gaps in
the staged ignore policy. This is a reproducible false-negative, not merely
a filename-pattern extension.

The bounded index query now uses `git ls-files -v -z` for the same two fixed
policy paths. Only ordinary tracked (`H`) policy sources with a clean
working-tree diff can establish shared coverage. Sources flagged as
assume-unchanged (`h`) or skip-worktree (`S`/`s`) are conservatively
excluded, even when their working-tree rules would match the probes. Invalid
index metadata fails with a sanitized error. No actual ignore pattern, path,
or secret is surfaced in findings.

Synthetic Git regressions reproduce hidden root-level edits under both flags
and a nested `app/.gitignore` skip-worktree case. The tests also verify
redacted counts, recovery after clearing the flags and staging the policy,
and no regression to ordinary staged ignore rules. The limitation remains:
this advisory tests eight representative paths, not every possible secret
or Git configuration. PR #66 is still a partial Issue #5 checkpoint stacked
on PR #65 and upstream PRs, requiring human review and eventual upstream
merges. No auto-merge, approval, or issue closure is authorized.

## Mid-probe ignore-policy edit isolation (2026-10-25)

A working-tree `.gitignore` can change between the initial clean-index
provenance check and the eight Git ignore probes. Without a second check,
a local-only change from a narrow rule to a broad `.env*` rule could make
missing shared policy look fully covered. The scanner now rechecks the
fixed index-tracked policy sources after the probes and accepts a match
only when its source is ordinary, tracked, and clean at both checkpoints.
An unstable source is conservatively counted as uncovered; findings remain
redacted and count-only. A synthetic Git regression changes the policy
between the first check and the probes, verifies 8/8 uncovered, then stages
the rule and verifies coverage recovers. This mitigates ordinary concurrent
edits; it is not an atomic Git snapshot or a defense against an adversary
who deliberately changes and restores files between checks. The PR remains
partial Issue #5 work, stacked on #65 and its predecessors.
