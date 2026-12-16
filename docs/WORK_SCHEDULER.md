# Klyvex Shield Work Scheduler

This file defines the order in which engineering tasks should be picked up. It is intentionally dependency-driven rather than date-driven.

## Scheduling rule

A task may start when all items in its `Depends on` section are complete or explicitly waived with a documented reason.

Do not skip forward simply because a later feature is more interesting.

## Queue

| Order | Work item | Depends on | Completion signal |
|---:|---|---|---|
| 1 | Freeze v0.1 scope and rule candidates | None | Product/threat/privacy/security docs reviewed |
| 2 | Finalize shared schemas | 1 | Representative examples validate against schemas |
| 3 | Build CodeGuard CLI skeleton | 2 | `scan`, `staged`, `ci` skeletons run deterministically |
| 4 | Git + secret + sensitive-file scanners | 2, 3 | Safe/vulnerable fixtures pass; secrets are redacted |
| 5 | Config + deployment-artifact checks | 3 | Fixtures/tests pass |
| 6 | Dependency inventory/advisory strategy | 3 | Inventory works; source/update design documented |
| 7 | Initial language/framework-aware rules | 2, 3, 4 | Each enabled rule has evidence and regression tests |
| 8 | Incremental watch mode | 3, stable scanners | Changed-file routing works without routine full rescans |
| 9 | Pre-commit/CI hardening | 3, 4, 5 | Stable machine output and policy exit codes |
| 10 | PHP Runtime MVP | 2 | Event -> rule -> risk -> incident path works locally |
| 11 | Runtime validation/tuning | 10 | Synthetic/authorized scenarios and overhead measured |
| 12 | Passive Back to Sender | 10, 11 | Timeline/evidence reconstruction works defensively |
| 13 | Node Runtime | 2, 10 | Shared parity scenarios pass |
| 14 | Release hardening | 4-13 as required | Docs, performance, compatibility and release process complete |

## Parallel work that is safe

The following may run in parallel once the shared specification is stable:

- writing test fixtures for independent CodeGuard rules
- documenting remediation guidance
- researching the dependency-advisory source/update strategy
- PHP runtime API design while CodeGuard scanner fixtures are being expanded
- performance fixture preparation

## Work that should not run in parallel prematurely

Avoid independently implementing PHP and Node runtime semantics before the shared schemas are stable. This creates specification drift.

Avoid building a hosted Hub, ML layer, AI analyst, WAF, or large dashboard during the v0.1 core build unless the product scope is deliberately revised.

## Per-task workflow

Every engineering task should follow:

```text
specification
 -> implementation
 -> unit tests
 -> safe/vulnerable fixtures or synthetic scenario
 -> false-positive/negative review
 -> performance/security review
 -> documentation
 -> merge
```

## Scheduler handoff format

When work is automated or handed to another coding agent, the prompt should identify:

1. Exact GitHub issue/task.
2. Allowed files/modules.
3. Required source documents/specifications.
4. Acceptance criteria.
5. Tests that must be run.
6. Explicit non-goals.
7. Whether commits/PRs may be created automatically.

This avoids vague prompts such as "continue Klyvex" that can cause scope drift.
