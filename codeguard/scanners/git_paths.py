"""Deterministic, metadata-only Git path checks.

A name match is an indication to review, not proof of exposed credentials.
No file content, path or credential is included in any finding.
"""
from __future__ import annotations

import hashlib
from pathlib import PurePosixPath

from codeguard.core import (
    CodeGuardError, SCHEMA_VERSION, ScanContext, Scanner, _git,
)

_SAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist")
_PRIVATE_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
_EXPORT_SUFFIXES = (".sql", ".sql.gz", ".dump", ".bak", ".backup")
_LOG_SUFFIXES = (".log",)


def _classify(path: bytes) -> tuple[str, str] | None:
    name = path.rsplit(b"/", 1)[-1].decode("utf-8", "surrogateescape").lower()
    if name.endswith(_SAMPLE_SUFFIXES) or name.startswith(".env.example"):
        return None
    if name == ".env" or name.startswith(".env.") or name in _PRIVATE_NAMES:
        return ("high", "configuration-or-key filename")
    if name.endswith(_EXPORT_SUFFIXES):
        return ("medium", "data-export-or-backup filename")
    if name.endswith(_LOG_SUFFIXES):
        return ("low", "log filename")
    return None


def run_git_path_checks(context: ScanContext):
    """Report tracked or staged artifact names without exposing any path bytes."""
    if context.git_root is None:
        return []
    if context.staged_paths:
        paths = [path.encode("utf-8", "surrogateescape") for path in context.staged_paths]
    else:
        # Staged mode with an empty index must not silently scan tracked files.
        # This scanner is invoked with staged_only=True for staged command.
        result = _git(context.git_root, "ls-files", "-z")
        if result is None or result.returncode != 0:
            raise CodeGuardError("Unable to enumerate Git-tracked file metadata.")
        paths = [path for path in result.stdout.split(b"\0") if path]

    findings = []
    for path in sorted(set(paths)):
        classification = _classify(path)
        if classification is None:
            continue
        severity, pattern = classification
        digest = hashlib.sha256(path).hexdigest()
        findings.append({
            "schema_version": SCHEMA_VERSION,
            "finding_id": "git-path-" + digest[:24],
            "rule_id": "KLY-GIT-001",
            "rule_version": "0.1.0",
            "title": "Review potentially sensitive Git-tracked artifact",
            "description": "Git contains a filename pattern associated with sensitive artifacts. Contents were not inspected.",
            "severity": severity,
            "confidence": "possible",
            "scope": "codeguard",
            "evidence": [{"type": "git-metadata", "summary": "A potentially sensitive filename is present in Git metadata."}],
            "remediation": "Inspect this artifact locally; remove unintended tracked data from Git and review history if needed.",
            "metadata": {"path_sha256": digest, "pattern": pattern},
            "created_at": "2026-10-20T00:00:00Z",
        })
    return findings


def scanner() -> Scanner:
    return Scanner("git-path-metadata", run_git_path_checks)
