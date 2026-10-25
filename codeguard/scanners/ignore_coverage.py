"""Conservative local Git ignore-policy coverage check.

Checks effective Git ignore behavior for fixed representative filenames.
Never enumerates or prints repository files, ignore patterns, or file contents.
"""
from __future__ import annotations

from codeguard.core import CodeGuardError, SCHEMA_VERSION, ScanContext, Scanner, _git

# Fixed, synthetic probes; these are not paths discovered in the repository.
_PROBES = (
    ".env",
    ".env.production",
    ".env.local",
    ".env.production.local",
    "app/.env",
    "app/.env.production",
    "app/.env.local",
    "app/.env.production.local",
)


def run_ignore_coverage(context: ScanContext) -> list[dict[str, object]]:
    """Return at most one low-severity advisory for missing effective ignore coverage."""
    if context.git_root is None:
        return []
    missing = 0
    for probe in _PROBES:
        # --no-index evaluates ignore patterns even if a file is already tracked.
        # Do not consult the user's global excludesfile: local project policy
        # should be reproducible across machines. .git/info/exclude still applies.
        result = _git(
            context.git_root, "-c", "core.excludesFile=",
            "check-ignore", "-q", "--no-index", "--", probe,
        )
        if result is None or result.returncode not in (0, 1):
            raise CodeGuardError("Unable to evaluate local Git ignore coverage.")
        if result.returncode == 1:
            missing += 1

    if not missing:
        return []
    return [{
        "schema_version": SCHEMA_VERSION,
        "finding_id": "git-ignore-coverage-v1",
        "rule_id": "KLY-GIT-002",
        "rule_version": "0.1.0",
        "title": "Review environment-file ignore coverage",
        "description": "One or more representative environment configuration filenames are not excluded by local Git ignore policy.",
        "severity": "low",
        "confidence": "possible",
        "scope": "codeguard",
        "evidence": [{
            "type": "git-ignore-policy",
            "summary": "Effective local Git ignore rules do not cover every tested environment filename.",
        }],
        "remediation": "Review project ignore policy and track only intentionally public configuration templates.",
        "metadata": {"uncovered_probe_count": missing, "probe_count": len(_PROBES)},
        "created_at": "2026-10-20T00:00:00Z",
    }]


def scanner() -> Scanner:
    return Scanner("git-ignore-coverage", run_ignore_coverage)
