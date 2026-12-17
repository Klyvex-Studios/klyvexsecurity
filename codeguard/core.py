# SPDX-License-Identifier: MPL-2.0
"""Local project discovery, configuration and scanner orchestration.

No vulnerability scanners are installed in the Issue #4 skeleton. A clean-looking
report must never be presented as evidence that a project is secure.
"""

from __future__ import annotations

import json
import math
import re
import subprocess
import threading
import tomllib
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterable, Mapping

SCHEMA_VERSION = "0.1.0"
SEVERITIES = ("informational", "low", "medium", "high", "critical")
CONFIDENCES = ("confirmed", "likely", "possible", "requires_review")
GIT_TIMEOUT_SECONDS = 10
FINDING_FIELDS = {
    "schema_version", "finding_id", "rule_id", "rule_version", "title",
    "description", "severity", "confidence", "scope", "category", "location",
    "evidence", "remediation", "metadata", "created_at",
}
LOCATION_FIELDS = {"path", "line", "column"}
EVIDENCE_FIELDS = {"type", "summary", "value", "redacted"}
SENSITIVE_METADATA_KEYS = {
    "secret", "password", "passwd", "token", "api_key", "apikey",
    "private_key", "authorization", "credential", "credentials",
}
SENSITIVE_TEXT = re.compile(
    r"(?i)(?:bearer\s+[A-Za-z0-9._~+/=-]{8,}|"
    r"(?:secret|password|passwd|token|api[_-]?key|private[_-]?key|authorization)"
    r"\s*[:=]\s*\S+)"
)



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
    if file.is_symlink():
        raise CodeGuardError(".klyvex.toml must be a regular, non-symlink file.")
    if not file.exists():
        return Settings()
    if not file.is_file():
        raise CodeGuardError(".klyvex.toml must be a regular, non-symlink file.")
    try:
        with file.open("rb") as stream:
            config = tomllib.load(stream)
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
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


# Staged filenames are untrusted input; subprocess.run(capture_output=True)
# would buffer the entire Git diff before we could enforce a limit.
MAX_STAGED_PATH_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_STAGED_PATH_RECORDS = 100_000


def _bounded_staged_output(root: Path) -> bytes:
    """Read only staged filenames, with fixed memory/time and sanitized errors."""
    # Include Git type changes (T) and unresolved merge conflicts (U).
    # Without either status, sensitive staged filenames can silently disappear
    # from the inventory. Only names are read; no conflict blobs are inspected.
    try:
        process = subprocess.Popen(
            ["git", "-C", str(root), "diff", "--cached", "--name-only",
             "--diff-filter=ACMRTU", "-z"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise CodeGuardError(
            "Staged mode requires a working Git installation and index."
        ) from exc

    expired = threading.Event()

    def on_timeout() -> None:
        if process.poll() is None:
            expired.set()
            try:
                process.kill()
            except OSError:
                pass

    timer = threading.Timer(GIT_TIMEOUT_SECONDS, on_timeout)
    timer.daemon = True
    timer.start()
    try:
        if process.stdout is None:
            raise CodeGuardError("Unable to enumerate staged Git filenames.")
        output = process.stdout.read(MAX_STAGED_PATH_OUTPUT_BYTES + 1)
        if len(output) > MAX_STAGED_PATH_OUTPUT_BYTES:
            raise CodeGuardError(
                "Staged Git filename inventory exceeds the supported output limit."
            )
        process.wait()
        if expired.is_set() or process.returncode != 0:
            raise CodeGuardError("Unable to enumerate staged Git filenames.")
        return output
    except (OSError, ValueError, TypeError) as exc:
        raise CodeGuardError("Unable to enumerate staged Git filenames.") from exc
    finally:
        timer.cancel()
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
            process.wait()
        if process.stdout is not None:
            process.stdout.close()


def staged_paths_for(root: Path) -> tuple[str, ...]:
    output = _bounded_staged_output(root)
    # Git -z must end every nonempty record with NUL. Empty records (even
    # an otherwise lone NUL) are malformed; skipping them could hide a
    # truncated or corrupted staged inventory and produce a false clean scan.
    if output and (
        not output.endswith(b"\0")
        or output.startswith(b"\0")
        or b"\0\0" in output
    ):
        raise CodeGuardError("Malformed local staged-path inventory.")
    paths: list[str] = []
    for item in output.split(b"\0"):
        if not item:
            continue
        if len(paths) >= MAX_STAGED_PATH_RECORDS:
            raise CodeGuardError(
                "Staged Git filename inventory exceeds the supported record limit."
            )
        paths.append(item.decode("utf-8", errors="surrogateescape"))
    # No staged contents or filenames appear in errors or finding evidence.
    return tuple(sorted(paths))


def create_context(project: str | Path = ".", *, staged: bool = False) -> ScanContext:
    root, git_root = discover_project(project)
    settings = load_settings(root)
    if staged and git_root is None:
        raise CodeGuardError("Staged mode requires a Git repository.")
    paths = staged_paths_for(root) if staged else ()
    return ScanContext(root=root, git_root=git_root, staged_paths=paths, settings=settings)


def _validate_public_text(
    value: object, field_name: str, *, allow_empty: bool = True
) -> str:
    if not isinstance(value, str) or (not allow_empty and not value):
        raise CodeGuardError(f"A scanner produced an invalid {field_name}.")
    if any(unicodedata.category(char) in ("Cc", "Cf") for char in value):
        raise CodeGuardError(f"A scanner produced unsafe control characters in {field_name}.")
    if SENSITIVE_TEXT.search(value):
        raise CodeGuardError(f"A scanner attempted to expose sensitive text in {field_name}.")
    return value


def _validate_json_value(value: object, field_name: str) -> object:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return _validate_public_text(value, field_name)
    if isinstance(value, list):
        return [
            _validate_json_value(element, f"{field_name}[]")
            for element in value
        ]
    if isinstance(value, dict):
        cleaned: dict[str, object] = {}
        for key, element in value.items():
            if not isinstance(key, str):
                raise CodeGuardError(f"A scanner produced a non-string key in {field_name}.")
            _validate_public_text(key, f"{field_name} key", allow_empty=False)
            normalized_key = key.lower().replace("-", "_")
            if normalized_key in SENSITIVE_METADATA_KEYS:
                raise CodeGuardError(f"A scanner attempted to expose sensitive metadata in {field_name}.")
            cleaned[key] = _validate_json_value(element, "metadata value")
        return cleaned
    raise CodeGuardError(f"A scanner produced a non-JSON value in {field_name}.")


def _validate_timestamp(value: object) -> str:
    text = _validate_public_text(value, "created_at", allow_empty=False)
    if re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})",
        text,
    ) is None:
        raise CodeGuardError("A scanner produced an invalid created_at timestamp.")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CodeGuardError("A scanner produced an invalid created_at timestamp.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CodeGuardError("A scanner produced a created_at timestamp without a timezone.")
    return text


def validate_finding(item: Mapping[str, object]) -> dict[str, object]:
    """Validate the complete shared Finding contract and return a safe copy."""
    required = {
        "schema_version", "finding_id", "rule_id", "rule_version", "title",
        "severity", "confidence", "scope", "evidence", "created_at",
    }
    if not isinstance(item, Mapping) or not required.issubset(item):
        raise CodeGuardError("A scanner produced an incomplete Finding record.")
    unknown = set(item) - FINDING_FIELDS
    if unknown:
        raise CodeGuardError("A scanner produced unsupported Finding properties.")

    if item["schema_version"] != SCHEMA_VERSION or item["scope"] != "codeguard":
        raise CodeGuardError("A scanner produced an incompatible Finding record.")
    if item["severity"] not in SEVERITIES or item["confidence"] not in CONFIDENCES:
        raise CodeGuardError("A scanner produced an invalid Finding classification.")

    finding_id = _validate_public_text(item["finding_id"], "finding_id", allow_empty=False)
    rule_id = _validate_public_text(item["rule_id"], "rule_id", allow_empty=False)
    if re.fullmatch(r"KLY-[A-Z0-9]+-[0-9]{3}", rule_id) is None:
        raise CodeGuardError("A scanner produced an invalid rule ID.")

    result: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "finding_id": finding_id,
        "rule_id": rule_id,
        "rule_version": _validate_public_text(
            item["rule_version"], "rule_version", allow_empty=False
        ),
        "title": _validate_public_text(item["title"], "title", allow_empty=False),
        "severity": item["severity"],
        "confidence": item["confidence"],
        "scope": "codeguard",
        "created_at": _validate_timestamp(item["created_at"]),
    }

    for key in ("description", "category", "remediation"):
        if key in item:
            result[key] = _validate_public_text(item[key], key)

    if "location" in item:
        location = item["location"]
        if location is None:
            result["location"] = None
        elif isinstance(location, dict):
            if set(location) - LOCATION_FIELDS:
                raise CodeGuardError("A scanner produced unsupported location properties.")
            clean_location: dict[str, object] = {}
            if "path" in location:
                clean_location["path"] = _validate_public_text(location["path"], "location.path")
            for key in ("line", "column"):
                if key in location:
                    value = location[key]
                    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                        raise CodeGuardError(f"A scanner produced an invalid location.{key}.")
                    clean_location[key] = value
            result["location"] = clean_location
        else:
            raise CodeGuardError("A scanner produced a malformed location.")

    evidence = item["evidence"]
    if not isinstance(evidence, list) or not evidence:
        raise CodeGuardError("A scanner produced a Finding without evidence.")
    clean_evidence: list[dict[str, object]] = []
    for element in evidence:
        if not isinstance(element, dict) or set(element) - EVIDENCE_FIELDS:
            raise CodeGuardError("A scanner produced malformed evidence.")
        if "type" not in element or "summary" not in element:
            raise CodeGuardError("A scanner produced malformed evidence.")
        clean_element: dict[str, object] = {
            "type": _validate_public_text(element["type"], "evidence.type"),
            "summary": _validate_public_text(
                element["summary"], "evidence.summary", allow_empty=False
            ),
        }
        redacted = element.get("redacted", False)
        if not isinstance(redacted, bool):
            raise CodeGuardError("A scanner produced an invalid evidence.redacted flag.")
        if "redacted" in element:
            clean_element["redacted"] = redacted
        if "value" in element:
            value = element["value"]
            if redacted:
                if not (value is None or isinstance(value, (str, int, float, bool))):
                    raise CodeGuardError("A scanner produced an invalid evidence.value.")
                if isinstance(value, float) and not math.isfinite(value):
                    raise CodeGuardError("A scanner produced an invalid evidence.value.")
                clean_element["value"] = "<redacted>"
            elif isinstance(value, str):
                raise CodeGuardError("A scanner attempted to emit unredacted text evidence.")
            elif value is None or isinstance(value, (bool, int, float)):
                clean_element["value"] = value
            else:
                raise CodeGuardError("A scanner produced an invalid evidence.value.")
        clean_evidence.append(clean_element)
    result["evidence"] = clean_evidence

    if "metadata" in item:
        metadata = item["metadata"]
        if not isinstance(metadata, dict):
            raise CodeGuardError("A scanner produced malformed metadata.")
        result["metadata"] = _validate_json_value(metadata, "metadata")

    try:
        json.dumps(result, sort_keys=True, ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise CodeGuardError("A scanner produced a non-serializable Finding record.") from exc
    return result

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
            # Scanner implementations are not trusted to supply safe exception text.
            # Catch both eager and lazy execution failures, but preserve our own
            # contract-validation errors (which use fixed, sanitized messages).
            try:
                iterator = iter(self._scanners[name].run(context))
            except Exception:
                raise RuntimeError("Scanner execution failed.") from None
            while True:
                try:
                    raw = next(iterator)
                except StopIteration:
                    break
                except Exception:
                    raise RuntimeError("Scanner execution failed.") from None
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
