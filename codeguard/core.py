"""Local project discovery, configuration and scanner orchestration.

No vulnerability scanners are installed in the Issue #4 skeleton. A clean-looking
report must never be presented as evidence that a project is secure.
"""

from __future__ import annotations

import re
import subprocess
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Mapping

SCHEMA_VERSION = "0.1.0"
SEVERITIES = ("informational", "low", "medium", "high", "critical")
CONFIDENCES = ("confirmed", "likely", "possible", "requires_review")
GIT_TIMEOUT_SECONDS = 10


class CodeGuardError(Exception):
    """A safe, user-facing project or configuration error."""


@dataclass(frozen=True)
class Settings:
    fail_on: str = "high"


@dataclass(frozen=True)
class ScanContext:
    root: Path
    git_root: Path | None
    staged_paths: tuple[str, ...] = ()
    settings: Settings = field(default_factory=Settings)


@dataclass(frozen=True)
class Scanner:
    """Future scanners must return redacted, schema-compatible Finding objects."""

    name: str
    run: Callable[[ScanContext], Iterable[Mapping[str, object]]]


def _git(path: Path, *args: str) -> subprocess.CompletedProcess[bytes] | None:
    """Run Git without a shell, network access, hooks or unbounded execution."""
    try:
        return subprocess.run(
            ["git", "-C", str(path), *args],
            capture_output=True,
            check=False,
            timeout=GIT_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def git_root_for(path: Path) -> Path | None:
    result = _git(path, "rev-parse", "--show-toplevel")
    if result is None or result.returncode != 0:
        return None
    try:
        resolved = Path(result.stdout.decode("utf-8", errors="surrogateescape").strip()).resolve()
        return resolved if resolved.is_dir() else None
    except (OSError, ValueError):
        return None


def discover_project(path: str | Path = ".") -> tuple[Path, Path | None]:
    """Prefer a Git worktree root; otherwise use the nearest recognized project marker."""
    candidate = Path(path).expanduser().resolve()
    if not candidate.is_dir():
        raise CodeGuardError("The project path must be an existing directory.")
    git_root = git_root_for(candidate)
    if git_root is not None:
        return git_root, git_root
    for directory in (candidate, *candidate.parents):
        if any((directory / marker).is_file() for marker in (
            ".klyvex.toml", "composer.json", "package.json", "pyproject.toml",
        )):
            return directory, None
    return candidate, None


def load_settings(root: Path) -> Settings:
    file = root / ".klyvex.toml"
    if not file.exists():
        return Settings()
    if not file.is_file() or file.is_symlink():
        raise CodeGuardError(".klyvex.toml must be a regular, non-symlink file.")
    try:
        with file.open("rb") as stream:
            config = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise CodeGuardError("Unable to read or parse .klyvex.toml.") from exc
    if set(config) != {"codeguard"}:
        raise CodeGuardError("Config must contain only a [codeguard] table.")
    settings = config["codeguard"]
    if not isinstance(settings, dict) or set(settings) - {"fail_on"}:
        raise CodeGuardError("Unknown or malformed [codeguard] configuration.")
    fail_on = settings.get("fail_on", "high")
    if not isinstance(fail_on, str) or fail_on not in SEVERITIES:
        raise CodeGuardError("[codeguard].fail_on must be a valid severity.")
    return Settings(fail_on=fail_on)


def staged_paths_for(root: Path) -> tuple[str, ...]:
    result = _git(root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    if result is None or result.returncode != 0:
        raise CodeGuardError("Staged mode requires a working Git installation and index.")
    # Do not open or print staged file contents; actual staged scanners come later.
    paths = (item.decode("utf-8", errors="surrogateescape")
             for item in result.stdout.split(b"\0") if item)
    return tuple(sorted(paths))


def create_context(project: str | Path = ".", *, staged: bool = False) -> ScanContext:
    root, git_root = discover_project(project)
    settings = load_settings(root)
    if staged and git_root is None:
        raise CodeGuardError("Staged mode requires a Git repository.")
    paths = staged_paths_for(root) if staged else ()
    return ScanContext(root=root, git_root=git_root, staged_paths=paths, settings=settings)


def validate_finding(item: Mapping[str, object]) -> dict[str, object]:
    """Fail closed on obviously malformed results before showing an untrusted finding."""
    required = {
        "schema_version", "finding_id", "rule_id", "rule_version", "title",
        "severity", "confidence", "scope", "evidence", "created_at",
    }
    if not isinstance(item, Mapping) or not required.issubset(item):
        raise CodeGuardError("A scanner produced an incomplete Finding record.")
    if item["schema_version"] != SCHEMA_VERSION or item["scope"] != "codeguard":
        raise CodeGuardError("A scanner produced an incompatible Finding record.")
    if item["severity"] not in SEVERITIES or item["confidence"] not in CONFIDENCES:
        raise CodeGuardError("A scanner produced an invalid Finding classification.")
    if not isinstance(item["finding_id"], str) or not item["finding_id"]:
        raise CodeGuardError("A scanner produced an invalid finding ID.")
    if not isinstance(item["rule_id"], str) or re.fullmatch(
        r"KLY-[A-Z0-9]+-[0-9]{3}", item["rule_id"]
    ) is None:
        raise CodeGuardError("A scanner produced an invalid rule ID.")
    for key in ("rule_version", "title", "created_at"):
        if not isinstance(item[key], str) or not item[key]:
            raise CodeGuardError("A scanner produced an invalid Finding field.")
    evidence = item["evidence"]
    if not isinstance(evidence, list) or not evidence:
        raise CodeGuardError("A scanner produced a Finding without evidence.")
    for element in evidence:
        if (not isinstance(element, dict)
            or not isinstance(element.get("type"), str)
            or not isinstance(element.get("summary"), str)
            or not element["summary"]):
            raise CodeGuardError("A scanner produced malformed evidence.")
        # Defensive default: no scanner may emit an unredacted string value.
        if isinstance(element.get("value"), str) and element.get("redacted") is not True:
            raise CodeGuardError("A scanner attempted to emit unredacted text evidence.")
    return dict(item)


class ScannerRegistry:
    def __init__(self) -> None:
        self._scanners: dict[str, Scanner] = {}

    def register(self, scanner: Scanner) -> None:
        if (not isinstance(scanner, Scanner) or not isinstance(scanner.name, str)
            or re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", scanner.name) is None
            or not callable(scanner.run)):
            raise CodeGuardError("Invalid scanner registration.")
        if scanner.name in self._scanners:
            raise CodeGuardError("Scanner names must be unique.")
        self._scanners[scanner.name] = scanner

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._scanners))

    def collect(self, context: ScanContext) -> list[dict[str, object]]:
        findings: list[dict[str, object]] = []
        seen: set[str] = set()
        for name in self.names:
            for raw in self._scanners[name].run(context):
                finding = validate_finding(raw)
                identity = str(finding["finding_id"])
                if identity in seen:
                    raise CodeGuardError("Duplicate Finding ID generated.")
                seen.add(identity)
                findings.append(finding)
        return sorted(findings, key=lambda value: (
            str(value["rule_id"]),
            str((value.get("location") or {}).get("path", "")),
            int((value.get("location") or {}).get("line", 0)),
            str(value["finding_id"]),
        ))


def is_policy_failure(findings: Iterable[Mapping[str, object]], fail_on: str) -> bool:
    threshold = SEVERITIES.index(fail_on)
    return any(SEVERITIES.index(str(item["severity"])) >= threshold for item in findings)


def build_report(mode: str, context: ScanContext, registry: ScannerRegistry) -> dict[str, object]:
    findings = registry.collect(context)
    return {
        "schema_version": SCHEMA_VERSION,
        "mode": mode,
        "project_root": str(context.root),
        "git_repository": context.git_root is not None,
        "staged_file_count": len(context.staged_paths) if mode == "staged" else None,
        "scanners": list(registry.names),
        "findings": findings,
        "finding_count": len(findings),
        "coverage_notice": (
            "No detection scanners are registered. Zero findings does not imply security."
            if not registry.names
            else "Only registered scanner rules were evaluated; coverage is limited."
        ),
    }
