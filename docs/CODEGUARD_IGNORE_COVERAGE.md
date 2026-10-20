# CodeGuard Git ignore-policy advisory (Issue #5 checkpoint)

This bounded addition introduces `KLY-GIT-002` for local Git repositories.
It is a **low-severity, possible-confidence advisory**, not proof that
a credential is present or that a repository has been compromised.

## Rule behavior

- In `scan` and `ci`, check whether the repository's effective local Git
  ignore rules exclude two fixed representative environment-file names.
- Uses `git check-ignore --no-index --quiet` so already-tracked files do
  not mask missing policy coverage. No shell, network, hooks, source reads,
  or secret contents are required.
- Deliberately disables the user-level global excludes file when probing;
  a team policy must work without a developer's personal Git configuration.
  Local repository ignore rules and `.git/info/exclude` still participate.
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
coverage, not every sensitive extension, nested directory, deployment
artifact, or arbitrary ignore-policy exception. Git ignore rules also do
not retroactively untrack already-committed files. The scanner does not
read Git object contents or search Git history.

The fixtures are not a measured real-world false-positive rate. Before
claiming Issue #5 complete, evaluate real authorized repositories and add
content-based secret detection, sensitive-data fixtures, and other
deployment-artifact checks. Do not close Issue #5 on this checkpoint.

Note: `.git/info/exclude` still participates in the effective local result, but
is not shared in version control. Teams should review checked-in `.gitignore`
separately before claiming portable coverage across developer machines.

## Verified CI checkpoint

GitHub Actions run `39494687114` completed its Python 3.11 and 3.13 jobs
successfully on code commit `bc72a3d65d0837636bbee279b2263b786f1c53f3`.
Both jobs passed schema validation, CodeGuard unit tests, and CLI entry-point
checks. This does not substitute for review or upstream PR merges.
