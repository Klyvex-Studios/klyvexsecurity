# SPDX-License-Identifier: MPL-2.0
"""Local-only deterministic dependency manifest/lockfile inventory and advisory matcher.

Security boundaries:
- Never performs network calls or invokes external package managers.
- Never executes project code (e.g. setup.py is intentionally ignored).
- Enforces strict file size, symlink, and root-confinement bounds on all reads.
- Fails safely when local advisory intelligence is missing, untrusted, corrupted,
  hash-mismatched, or stale beyond TTL — never claiming zero vulnerabilities.
- Explicitly reports unsupported ecosystem manifests rather than treating them as clean.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import tomllib
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from codeguard.core import (
    SCHEMA_VERSION,
    SEVERITIES,
    ScanContext,
    Scanner,
)

MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_ADVISORY_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_DEPENDENCIES_PER_FILE = 10_000
MAX_LOCKFILE_DEPTH = 32
MAX_CLOCK_SKEW_SECONDS = 300

RULE_VULNERABLE_DEP = "KLY-DEP-001"
RULE_ADVISORY_STATUS = "KLY-DEP-002"
RULE_UNSUPPORTED_ECOSYSTEM = "KLY-DEP-003"
RULE_VERSION = "0.1.0"

SUPPORTED_ECOSYSTEMS = ("npm", "Packagist", "PyPI")
_REPO_INTELLIGENCE_DIR = Path(__file__).resolve().parents[2] / "intelligence"
_PACKAGED_INTELLIGENCE_DIR = Path(__file__).resolve().parents[1] / "_intelligence"


def _default_intelligence_dir() -> Path:
    if (_REPO_INTELLIGENCE_DIR / "advisories" / "index.json").is_file():
        return _REPO_INTELLIGENCE_DIR
    return _PACKAGED_INTELLIGENCE_DIR


_DEFAULT_INTELLIGENCE_DIR = _default_intelligence_dir()
DEFAULT_ADVISORY_PATH = _DEFAULT_INTELLIGENCE_DIR / "advisories" / "index.json"
DEFAULT_REMEDIATION_PATH = (
    _DEFAULT_INTELLIGENCE_DIR / "remediation" / "dependency_guidance.json"
)

_UNSUPPORTED_MANIFESTS: tuple[tuple[str, str, str], ...] = (
    ("Cargo.toml", "Cargo", "Rust/Cargo manifests are not parsed in v0.1."),
    ("Cargo.lock", "Cargo", "Rust/Cargo lockfiles are not parsed in v0.1."),
    ("Gemfile", "RubyGems", "Ruby/Bundler manifests are not parsed in v0.1."),
    ("Gemfile.lock", "RubyGems", "Ruby/Bundler lockfiles are not parsed in v0.1."),
    ("Pipfile", "PyPI", "Pipenv manifests are not parsed in v0.1."),
    ("Pipfile.lock", "PyPI", "Pipenv lockfiles are not parsed in v0.1."),
    ("build.gradle", "Gradle", "Gradle manifests are not parsed in v0.1."),
    ("build.gradle.kts", "Gradle", "Gradle Kotlin manifests are not parsed in v0.1."),
    ("go.mod", "Go", "Go module manifests are not parsed in v0.1."),
    ("go.sum", "Go", "Go module checksum files are not parsed in v0.1."),
    ("packages.lock.json", "NuGet", "NuGet lockfiles are not parsed in v0.1."),
    ("pnpm-lock.yaml", "npm", "pnpm lockfiles are not parsed in v0.1."),
    ("poetry.lock", "PyPI", "Poetry lockfiles are not parsed in v0.1."),
    ("pom.xml", "Maven", "Maven POM manifests are not parsed in v0.1."),
    ("uv.lock", "PyPI", "uv lockfiles are not parsed in v0.1."),
    ("yarn.lock", "npm", "Yarn lockfiles are not parsed in v0.1."),
)

_COMPOSER_PLATFORM_EXACT = frozenset({
    "php",
    "php-64bit",
    "php-ipv6",
    "php-zts",
    "php-debug",
    "hhvm",
    "composer",
    "composer-plugin-api",
    "composer-runtime-api",
})

_ADVISORY_ID_RE = re.compile(
    r"^(?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-[0-9]{4}-[0-9]{4,}|"
    r"PYSEC-[0-9]{4}-[0-9]+|OSV-[A-Za-z0-9-]+)$"
)
_ISO_UTC_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})$"
)
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_VERSION_RE = re.compile(
    r"^[vV]?(?P<release>[0-9]+(?:\.[0-9]+){0,3})"
    r"(?:(?P<pre_sep>[-._]?)(?P<pre>(?:dev|alpha|beta|rc|post|a|b|c)[A-Za-z0-9.-]*|"
    r"[A-Za-z][A-Za-z0-9.-]*))?"
    r"(?:\+(?P<build>[A-Za-z0-9.-]+))?$"
)
_COMPARATOR_RE = re.compile(
    r"^(?P<op><=|>=|===|==|!=|<|>|=)\s*(?P<ver>[^\s,]+)$"
)
_PEP508_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\s*\[[^\]]*\])?"
    r"\s*(?P<rest>.*)$"
)
_URL_SCHEME_RE = re.compile(r"(?i)(?:https?|ssh|git\+https?|git\+ssh|ftp)://")


@dataclass(frozen=True)
class DependencyRecord:
    """A single dependency entry parsed from a local manifest or lockfile."""

    ecosystem: str
    name: str
    display_name: str
    version_spec: str
    is_exact: bool
    source_file: str
    source_kind: str
    line: int | None = None


@dataclass(frozen=True)
class UnsupportedManifest:
    """A recognized manifest/lockfile from an ecosystem unsupported in v0.1."""

    path: str
    ecosystem: str
    reason: str


@dataclass(frozen=True)
class ParseIssue:
    """A supported manifest/lockfile that could not be safely parsed."""

    path: str
    ecosystem: str
    reason: str


@dataclass(frozen=True)
class InventoryResult:
    """Deterministic dependency inventory collected from a project directory."""

    dependencies: tuple[DependencyRecord, ...]
    scanned_files: tuple[str, ...]
    unsupported_manifests: tuple[UnsupportedManifest, ...]
    parse_issues: tuple[ParseIssue, ...]


@dataclass(frozen=True)
class AdvisoryRecord:
    """A validated advisory record loaded from a local snapshot."""

    id: str
    ecosystem: str
    package: str
    affected_ranges: tuple[str, ...]
    fixed_version: str | None
    severity: str
    summary: str
    references: tuple[str, ...]
    aliases: tuple[str, ...] = ()
    category: str = "dependency-vulnerability"


@dataclass(frozen=True)
class AdvisoryLoadResult:
    """Outcome of validating and loading a local advisory bundle."""

    status: str
    intelligence_version: str | None
    generated_at: str | None
    ttl_seconds: int | None
    sha256: str | None
    advisories: tuple[AdvisoryRecord, ...]
    detail: str


@dataclass(frozen=True)
class ParsedVersion:
    """Normalized SemVer/PEP-440-compatible version for deterministic ordering."""

    raw: str
    release: tuple[int, ...]
    pre_rank: int
    pre_parts: tuple[tuple[int, int | str], ...]


@dataclass(frozen=True)
class _Bound:
    version: ParsedVersion
    inclusive: bool


@dataclass(frozen=True)
class _Interval:
    lower: _Bound | None = None
    upper: _Bound | None = None
    excludes: tuple[ParsedVersion, ...] = ()


def _sanitize_text(value: str) -> str:
    """Remove control/format characters so finding text satisfies core contract."""
    cleaned = "".join(
        " " if unicodedata.category(ch) in ("Cc", "Cf") else ch
        for ch in value
    )
    return " ".join(cleaned.split())


def _normalize_package_name(ecosystem: str, name: str) -> str:
    cleaned = name.strip()
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", cleaned).lower()
    return cleaned.lower()


def _sanitize_version_spec(spec: str) -> str:
    cleaned = _sanitize_text(spec).strip()
    if _URL_SCHEME_RE.search(cleaned) or "@" in cleaned:
        return "<url-reference>"
    return cleaned


_SAFE_PKG_NAME_RE = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9._/@-]{0,213}$")


def _normalize_utc(moment: datetime | None) -> datetime:
    if moment is None:
        return datetime.now(timezone.utc)
    if moment.tzinfo is None or moment.utcoffset() is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _format_utc(moment: datetime) -> str:
    utc = _normalize_utc(moment)
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc_timestamp(text: str) -> datetime | None:
    if not isinstance(text, str) or _ISO_UTC_RE.fullmatch(text) is None:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _deterministic_id(prefix: str, *parts: str) -> str:
    payload = "\0".join(parts).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:16]
    return f"{prefix}-{digest}"


def _read_bounded_file(
    path: Path,
    max_bytes: int,
    *,
    root: Path | None = None,
) -> tuple[bytes | None, str | None]:
    """Read a regular, non-symlink local file within strict size and root bounds."""
    try:
        if path.is_symlink():
            return None, "File is a symlink and was rejected for safety."
        if not path.exists():
            return None, "File does not exist."
        if not path.is_file():
            return None, "Path is not a regular file."
        if root is not None:
            resolved_root = root.resolve()
            resolved_path = path.resolve()
            try:
                resolved_path.relative_to(resolved_root)
            except ValueError:
                return None, "File resolves outside the project root."
        stat_info = path.stat()
        if stat_info.st_size > max_bytes:
            return None, f"File exceeds the maximum supported size ({max_bytes} bytes)."
        with path.open("rb") as stream:
            data = stream.read(max_bytes + 1)
        if len(data) > max_bytes:
            return None, f"File exceeds the maximum supported size ({max_bytes} bytes)."
        return data, None
    except OSError:
        return None, "Unable to read local file."


def parse_version(raw: str) -> ParsedVersion | None:
    """Parse a SemVer / PEP-440-style version string into a comparable object."""
    text = raw.strip()
    if not text or len(text) > 128:
        return None
    match = _VERSION_RE.fullmatch(text)
    if match is None:
        return None
    release = tuple(int(part) for part in match.group("release").split("."))
    pre_raw = match.group("pre")
    if not pre_raw:
        return ParsedVersion(raw=text, release=release, pre_rank=0, pre_parts=())

    lower_pre = pre_raw.lower()
    if lower_pre.startswith("post"):
        pre_rank = 1
        remainder = lower_pre[4:]
    elif lower_pre.startswith("dev"):
        pre_rank = -5
        remainder = lower_pre[3:]
    elif lower_pre.startswith("alpha"):
        pre_rank = -4
        remainder = lower_pre[5:]
    elif lower_pre.startswith("beta"):
        pre_rank = -3
        remainder = lower_pre[4:]
    elif lower_pre.startswith("rc"):
        pre_rank = -2
        remainder = lower_pre[2:]
    elif lower_pre.startswith("a") and (len(lower_pre) == 1 or lower_pre[1].isdigit() or lower_pre[1] in ".-"):
        pre_rank = -4
        remainder = lower_pre[1:]
    elif lower_pre.startswith("b") and (len(lower_pre) == 1 or lower_pre[1].isdigit() or lower_pre[1] in ".-"):
        pre_rank = -3
        remainder = lower_pre[1:]
    elif lower_pre.startswith("c") and (len(lower_pre) == 1 or lower_pre[1].isdigit() or lower_pre[1] in ".-"):
        pre_rank = -2
        remainder = lower_pre[1:]
    else:
        pre_rank = -1
        remainder = lower_pre

    tokens = [tok for tok in re.split(r"[.-]+", remainder) if tok]
    parts: list[tuple[int, int | str]] = []
    for token in tokens:
        if token.isdigit():
            parts.append((0, int(token)))
        else:
            parts.append((1, token))
    return ParsedVersion(
        raw=text,
        release=release,
        pre_rank=pre_rank,
        pre_parts=tuple(parts),
    )


def compare_versions(left: ParsedVersion, right: ParsedVersion) -> int:
    """Return -1 if left < right, 0 if equal, 1 if left > right."""
    max_len = max(len(left.release), len(right.release))
    l_rel = left.release + (0,) * (max_len - len(left.release))
    r_rel = right.release + (0,) * (max_len - len(right.release))
    if l_rel != r_rel:
        return -1 if l_rel < r_rel else 1
    if left.pre_rank != right.pre_rank:
        return -1 if left.pre_rank < right.pre_rank else 1
    if left.pre_parts != right.pre_parts:
        return -1 if left.pre_parts < right.pre_parts else 1
    return 0


def _satisfies_comparator(version: ParsedVersion, op: str, target: ParsedVersion) -> bool:
    cmp_val = compare_versions(version, target)
    if op == "<":
        return cmp_val < 0
    if op == "<=":
        return cmp_val <= 0
    if op == ">":
        return cmp_val > 0
    if op == ">=":
        return cmp_val >= 0
    if op in ("==", "=", "==="):
        return cmp_val == 0
    if op == "!=":
        return cmp_val != 0
    return False


def parse_affected_range(range_expr: str) -> tuple[tuple[str, ParsedVersion], ...] | None:
    """Parse a comma-separated conjunction of comparators (<, <=, >, >=, ==, !=)."""
    if not isinstance(range_expr, str) or not range_expr.strip():
        return None
    clauses: list[tuple[str, ParsedVersion]] = []
    for raw_part in range_expr.split(","):
        part = raw_part.strip()
        if not part:
            return None
        match = _COMPARATOR_RE.fullmatch(part)
        if match is None:
            return None
        op = match.group("op")
        if op not in ("<", "<=", ">", ">=", "==", "!="):
            return None
        parsed = parse_version(match.group("ver"))
        if parsed is None:
            return None
        clauses.append((op, parsed))
    return tuple(clauses) if clauses else None


def _clauses_to_interval(clauses: Sequence[tuple[str, ParsedVersion]]) -> _Interval | None:
    """Convert comparator clauses into a canonical interval; None if empty."""
    lower: _Bound | None = None
    upper: _Bound | None = None
    excludes: list[ParsedVersion] = []

    for op, target in clauses:
        if op in (">", ">="):
            candidate = _Bound(target, inclusive=(op == ">="))
            lower = _tighter_lower(lower, candidate)
        elif op in ("<", "<="):
            candidate = _Bound(target, inclusive=(op == "<="))
            upper = _tighter_upper(upper, candidate)
        elif op in ("==", "=", "==="):
            lower = _tighter_lower(lower, _Bound(target, inclusive=True))
            upper = _tighter_upper(upper, _Bound(target, inclusive=True))
        elif op == "!=":
            excludes.append(target)

    interval = _Interval(lower=lower, upper=upper, excludes=tuple(excludes))
    return interval if _interval_non_empty(interval) else None


def _tighter_lower(a: _Bound | None, b: _Bound | None) -> _Bound | None:
    if a is None:
        return b
    if b is None:
        return a
    cmp_val = compare_versions(a.version, b.version)
    if cmp_val > 0:
        return a
    if cmp_val < 0:
        return b
    return _Bound(a.version, inclusive=(a.inclusive and b.inclusive))


def _tighter_upper(a: _Bound | None, b: _Bound | None) -> _Bound | None:
    if a is None:
        return b
    if b is None:
        return a
    cmp_val = compare_versions(a.version, b.version)
    if cmp_val < 0:
        return a
    if cmp_val > 0:
        return b
    return _Bound(a.version, inclusive=(a.inclusive and b.inclusive))


def _interval_non_empty(interval: _Interval) -> bool:
    if interval.lower is not None and interval.upper is not None:
        cmp_val = compare_versions(interval.lower.version, interval.upper.version)
        if cmp_val > 0:
            return False
        if cmp_val == 0:
            if not (interval.lower.inclusive and interval.upper.inclusive):
                return False
            if any(compare_versions(interval.lower.version, exc) == 0 for exc in interval.excludes):
                return False
    return True


def _intervals_intersect(first: _Interval, second: _Interval) -> bool:
    combined = _Interval(
        lower=_tighter_lower(first.lower, second.lower),
        upper=_tighter_upper(first.upper, second.upper),
        excludes=first.excludes + second.excludes,
    )
    return _interval_non_empty(combined)


def _expand_caret(ver_text: str) -> list[tuple[str, ParsedVersion]] | None:
    parsed = parse_version(ver_text)
    if parsed is None:
        return None
    rel = parsed.release
    major = rel[0]
    minor = rel[1] if len(rel) > 1 else 0
    patch = rel[2] if len(rel) > 2 else 0
    if major > 0:
        upper = ParsedVersion(f"{major + 1}.0.0", (major + 1, 0, 0), 0, ())
    elif len(rel) == 1:
        upper = ParsedVersion("1.0.0", (1, 0, 0), 0, ())
    elif minor > 0 or len(rel) == 2:
        upper = ParsedVersion(f"0.{minor + 1}.0", (0, minor + 1, 0), 0, ())
    else:
        upper = ParsedVersion(f"0.0.{patch + 1}", (0, 0, patch + 1), 0, ())
    return [(">=", parsed), ("<", upper)]


def _expand_tilde(ver_text: str, *, ecosystem: str) -> list[tuple[str, ParsedVersion]] | None:
    parsed = parse_version(ver_text)
    if parsed is None:
        return None
    rel = parsed.release
    if len(rel) == 1:
        upper = ParsedVersion(f"{rel[0] + 1}.0.0", (rel[0] + 1, 0, 0), 0, ())
    elif len(rel) == 2 and ecosystem == "Packagist":
        upper = ParsedVersion(f"{rel[0] + 1}.0.0", (rel[0] + 1, 0, 0), 0, ())
    else:
        upper = ParsedVersion(f"{rel[0]}.{rel[1] + 1}.0", (rel[0], rel[1] + 1, 0), 0, ())
    return [(">=", parsed), ("<", upper)]


def _expand_compatible(ver_text: str) -> list[tuple[str, ParsedVersion]] | None:
    parsed = parse_version(ver_text)
    if parsed is None or len(parsed.release) < 2:
        return None
    prefix = list(parsed.release[:-1])
    prefix[-1] += 1
    upper_rel = tuple(prefix)
    upper = ParsedVersion(".".join(str(p) for p in upper_rel), upper_rel, 0, ())
    return [(">=", parsed), ("<", upper)]


def _expand_wildcard(token: str) -> list[tuple[str, ParsedVersion]] | None:
    cleaned = token.strip().lstrip("vV")
    if cleaned in ("*", "x", "X"):
        return []
    parts = cleaned.split(".")
    nums: list[int] = []
    for index, part in enumerate(parts):
        if part in ("*", "x", "X"):
            if index == 0:
                return []
            if not nums:
                return None
            lower_rel = tuple(nums) + (0,) * max(0, 3 - len(nums))
            upper_list = list(nums)
            upper_list[-1] += 1
            upper_rel = tuple(upper_list) + (0,) * max(0, 3 - len(upper_list))
            lower = ParsedVersion(".".join(str(p) for p in lower_rel), lower_rel, 0, ())
            upper = ParsedVersion(".".join(str(p) for p in upper_rel), upper_rel, 0, ())
            return [(">=", lower), ("<", upper)]
        if not part.isdigit():
            return None
        nums.append(int(part))
    return None


def _parse_manifest_branch(branch: str, *, ecosystem: str) -> _Interval | None | str:
    """Parse one OR-branch of a manifest version specifier.

    Returns:
      - _Interval: concrete parsed interval
      - "unbounded": wildcard/unpinned/unparseable range that cannot rule out advisories
      - None: contradictory/empty interval
    """
    text = branch.strip()
    if not text or len(text) > 256 or text in ("*", "x", "X", "latest", "next", "canary"):
        return "unbounded"
    if text.startswith("<") and text.endswith(">"):
        return "unbounded"

    hyphen_match = re.fullmatch(r"(?P<low>[^\s]+)\s+-\s+(?P<high>[^\s]+)", text)
    if hyphen_match is not None:
        low_ver = parse_version(hyphen_match.group("low"))
        high_ver = parse_version(hyphen_match.group("high"))
        if low_ver is None or high_ver is None:
            return "unbounded"
        return _clauses_to_interval([(">=", low_ver), ("<=", high_ver)])

    # Normalize spaces around operators so ">= 1.2.3 < 2.0.0" tokenizes cleanly.
    normalized = re.sub(r"(<=|>=|===|==|!=|~=|\^|~|<|>|=)\s+", r"\1", text)
    raw_tokens = [tok for tok in re.split(r"[\s,]+", normalized) if tok]
    if not raw_tokens:
        return "unbounded"

    clauses: list[tuple[str, ParsedVersion]] = []
    for token in raw_tokens:
        if token in ("*", "x", "X"):
            continue
        if token.startswith("~="):
            expanded = _expand_compatible(token[2:])
            if expanded is None:
                return "unbounded"
            clauses.extend(expanded)
            continue
        if token.startswith("^"):
            expanded = _expand_caret(token[1:])
            if expanded is None:
                return "unbounded"
            clauses.extend(expanded)
            continue
        if token.startswith("~"):
            expanded = _expand_tilde(token[1:], ecosystem=ecosystem)
            if expanded is None:
                return "unbounded"
            clauses.extend(expanded)
            continue
        if token.startswith(("==", "=")) and any(ch in token for ch in ("*", "x", "X")):
            ver_part = token.lstrip("=")
            expanded = _expand_wildcard(ver_part)
            if expanded is None:
                return "unbounded"
            clauses.extend(expanded)
            continue
        comp_match = _COMPARATOR_RE.fullmatch(token)
        if comp_match is not None:
            op = comp_match.group("op")
            ver_str = comp_match.group("ver")
            if any(ch in ver_str for ch in ("*", "x", "X")):
                expanded = _expand_wildcard(ver_str)
                if expanded is None:
                    return "unbounded"
                if op in ("==", "="):
                    clauses.extend(expanded)
                else:
                    return "unbounded"
                continue
            parsed = parse_version(ver_str)
            if parsed is None:
                return "unbounded"
            clauses.append((op, parsed))
            continue
        if any(ch in token for ch in ("*", "x", "X")):
            expanded = _expand_wildcard(token)
            if expanded is None:
                return "unbounded"
            clauses.extend(expanded)
            continue
        parsed = parse_version(token)
        if parsed is None:
            return "unbounded"
        clauses.append(("==", parsed))

    if not clauses:
        return "unbounded"
    return _clauses_to_interval(clauses)


def version_matches_advisory(
    version_spec: str,
    *,
    is_exact: bool,
    affected_ranges: Sequence[str],
    ecosystem: str,
) -> tuple[bool, str]:
    """Match a dependency version or range against an advisory's affected ranges.

    Returns (matched, confidence), where confidence is one of:
      - "confirmed": exact resolved version falls inside an affected range
      - "possible": concrete manifest range intersects an affected range
      - "requires_review": unbounded/unparseable version specifier cannot rule out advisory
      - "none": provably outside all affected ranges
    """
    parsed_ranges: list[tuple[tuple[str, ParsedVersion], ...]] = []
    for expr in affected_ranges:
        parsed = parse_affected_range(expr)
        if parsed is None:
            return True, "requires_review"
        parsed_ranges.append(parsed)

    if is_exact:
        exact_ver = parse_version(version_spec)
        if exact_ver is None:
            return True, "requires_review"
        for clauses in parsed_ranges:
            if all(_satisfies_comparator(exact_ver, op, bound) for op, bound in clauses):
                return True, "confirmed"
        return False, "none"

    advisory_intervals = [
        interval
        for clauses in parsed_ranges
        if (interval := _clauses_to_interval(clauses)) is not None
    ]
    if not advisory_intervals:
        return False, "none"

    branches = re.split(r"\|\|", version_spec) if version_spec.strip() else [""]
    saw_unbounded = False
    for branch in branches:
        parsed_branch = _parse_manifest_branch(branch, ecosystem=ecosystem)
        if parsed_branch == "unbounded":
            saw_unbounded = True
            continue
        if parsed_branch is None:
            continue
        if any(_intervals_intersect(parsed_branch, adv_int) for adv_int in advisory_intervals):
            return True, "possible"

    if saw_unbounded:
        return True, "requires_review"
    return False, "none"


def _find_json_key_line(text: str, key: str) -> int | None:
    pattern = re.compile(rf'^\s*"{re.escape(key)}"\s*:')
    for idx, line in enumerate(text.splitlines(), start=1):
        if pattern.search(line):
            return idx
    return None


def _parse_package_json(
    path: Path,
    root: Path,
) -> tuple[list[DependencyRecord], ParseIssue | None]:
    raw, err = _read_bounded_file(path, MAX_MANIFEST_BYTES, root=root)
    if err is not None or raw is None:
        return [], ParseIssue("package.json", "npm", err or "Unable to read package.json.")
    try:
        text = raw.decode("utf-8")
        data = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return [], ParseIssue("package.json", "npm", "Malformed UTF-8 or JSON in package.json.")
    if not isinstance(data, dict):
        return [], ParseIssue("package.json", "npm", "package.json root must be a JSON object.")

    records: list[DependencyRecord] = []
    seen: set[tuple[str, str]] = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        entries = data.get(section)
        if entries is None:
            continue
        if not isinstance(entries, dict):
            return [], ParseIssue("package.json", "npm", f"Malformed {section} section in package.json.")
        for pkg_name, spec in sorted(entries.items()):
            if (
                not isinstance(pkg_name, str)
                or not isinstance(spec, str)
                or _SAFE_PKG_NAME_RE.fullmatch(pkg_name) is None
            ):
                continue
            norm = _normalize_package_name("npm", pkg_name)
            safe_spec = _sanitize_version_spec(spec)
            key = (norm, safe_spec)
            if key in seen:
                continue
            seen.add(key)
            records.append(DependencyRecord(
                ecosystem="npm",
                name=norm,
                display_name=_sanitize_text(pkg_name),
                version_spec=safe_spec,
                is_exact=False,
                source_file="package.json",
                source_kind="manifest",
                line=_find_json_key_line(text, pkg_name),
            ))
            if len(records) > MAX_DEPENDENCIES_PER_FILE:
                return [], ParseIssue(
                    "package.json", "npm", "Dependency count exceeds supported per-file limit."
                )
    return records, None


def _extract_npm_lock_pkg_name(pkg_key: str) -> str | None:
    if not pkg_key:
        return None
    marker = "node_modules/"
    if marker in pkg_key:
        return pkg_key.rsplit(marker, 1)[-1]
    return None


def _walk_npm_v1_dependencies(
    deps: Mapping[str, object],
    out: list[tuple[str, str]],
    *,
    depth: int = 0,
) -> bool:
    if depth > MAX_LOCKFILE_DEPTH:
        return False
    for name, meta in sorted(deps.items()):
        if not isinstance(name, str) or not isinstance(meta, dict):
            continue
        version = meta.get("version")
        if isinstance(version, str) and version.strip():
            out.append((name, version.strip()))
            if len(out) > MAX_DEPENDENCIES_PER_FILE:
                return False
        nested = meta.get("dependencies")
        if isinstance(nested, dict):
            if not _walk_npm_v1_dependencies(nested, out, depth=depth + 1):
                return False
    return True


def _parse_package_lock(
    path: Path,
    root: Path,
) -> tuple[list[DependencyRecord], ParseIssue | None]:
    raw, err = _read_bounded_file(path, MAX_MANIFEST_BYTES, root=root)
    if err is not None or raw is None:
        return [], ParseIssue("package-lock.json", "npm", err or "Unable to read package-lock.json.")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return [], ParseIssue("package-lock.json", "npm", "Malformed UTF-8 or JSON in package-lock.json.")
    if not isinstance(data, dict):
        return [], ParseIssue("package-lock.json", "npm", "package-lock.json root must be a JSON object.")

    extracted: list[tuple[str, str]] = []
    packages = data.get("packages")
    dependencies = data.get("dependencies")
    if isinstance(packages, dict):
        for pkg_key, meta in sorted(packages.items()):
            if not isinstance(pkg_key, str) or not isinstance(meta, dict):
                continue
            pkg_name = _extract_npm_lock_pkg_name(pkg_key)
            if not pkg_name:
                continue
            version = meta.get("version")
            if isinstance(version, str) and version.strip():
                extracted.append((pkg_name, version.strip()))
                if len(extracted) > MAX_DEPENDENCIES_PER_FILE:
                    return [], ParseIssue(
                        "package-lock.json", "npm", "Dependency count exceeds supported per-file limit."
                    )
    elif isinstance(dependencies, dict):
        if not _walk_npm_v1_dependencies(dependencies, extracted):
            return [], ParseIssue(
                "package-lock.json", "npm", "Dependency tree exceeds supported depth or record limit."
            )
    else:
        return [], ParseIssue(
            "package-lock.json",
            "npm",
            "package-lock.json does not contain a supported packages or dependencies object.",
        )

    records: list[DependencyRecord] = []
    seen: set[tuple[str, str]] = set()
    for pkg_name, ver in extracted:
        if _SAFE_PKG_NAME_RE.fullmatch(pkg_name) is None:
            continue
        norm = _normalize_package_name("npm", pkg_name)
        safe_ver = _sanitize_version_spec(ver)
        key = (norm, safe_ver)
        if key in seen:
            continue
        seen.add(key)
        is_exact = parse_version(safe_ver) is not None
        records.append(DependencyRecord(
            ecosystem="npm",
            name=norm,
            display_name=_sanitize_text(pkg_name),
            version_spec=safe_ver,
            is_exact=is_exact,
            source_file="package-lock.json",
            source_kind="lockfile",
        ))
    return records, None


def _is_composer_platform(name: str) -> bool:
    lower = name.lower()
    return (
        lower in _COMPOSER_PLATFORM_EXACT
        or lower.startswith("ext-")
        or lower.startswith("lib-")
    )


def _parse_composer_json(
    path: Path,
    root: Path,
) -> tuple[list[DependencyRecord], ParseIssue | None]:
    raw, err = _read_bounded_file(path, MAX_MANIFEST_BYTES, root=root)
    if err is not None or raw is None:
        return [], ParseIssue("composer.json", "Packagist", err or "Unable to read composer.json.")
    try:
        text = raw.decode("utf-8")
        data = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return [], ParseIssue("composer.json", "Packagist", "Malformed UTF-8 or JSON in composer.json.")
    if not isinstance(data, dict):
        return [], ParseIssue("composer.json", "Packagist", "composer.json root must be a JSON object.")

    records: list[DependencyRecord] = []
    seen: set[tuple[str, str]] = set()
    for section in ("require", "require-dev"):
        entries = data.get(section)
        if entries is None:
            continue
        if not isinstance(entries, dict):
            return [], ParseIssue("composer.json", "Packagist", f"Malformed {section} section in composer.json.")
        for pkg_name, spec in sorted(entries.items()):
            if (
                not isinstance(pkg_name, str)
                or not isinstance(spec, str)
                or _SAFE_PKG_NAME_RE.fullmatch(pkg_name) is None
            ):
                continue
            if _is_composer_platform(pkg_name) or "/" not in pkg_name:
                continue
            norm = _normalize_package_name("Packagist", pkg_name)
            safe_spec = _sanitize_version_spec(spec)
            key = (norm, safe_spec)
            if key in seen:
                continue
            seen.add(key)
            records.append(DependencyRecord(
                ecosystem="Packagist",
                name=norm,
                display_name=_sanitize_text(pkg_name),
                version_spec=safe_spec,
                is_exact=False,
                source_file="composer.json",
                source_kind="manifest",
                line=_find_json_key_line(text, pkg_name),
            ))
            if len(records) > MAX_DEPENDENCIES_PER_FILE:
                return [], ParseIssue(
                    "composer.json", "Packagist", "Dependency count exceeds supported per-file limit."
                )
    return records, None


def _parse_composer_lock(
    path: Path,
    root: Path,
) -> tuple[list[DependencyRecord], ParseIssue | None]:
    raw, err = _read_bounded_file(path, MAX_MANIFEST_BYTES, root=root)
    if err is not None or raw is None:
        return [], ParseIssue("composer.lock", "Packagist", err or "Unable to read composer.lock.")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return [], ParseIssue("composer.lock", "Packagist", "Malformed UTF-8 or JSON in composer.lock.")
    if not isinstance(data, dict):
        return [], ParseIssue("composer.lock", "Packagist", "composer.lock root must be a JSON object.")

    if "packages" not in data and "packages-dev" not in data:
        return [], ParseIssue(
            "composer.lock",
            "Packagist",
            "composer.lock does not contain packages or packages-dev lists.",
        )

    records: list[DependencyRecord] = []
    seen: set[tuple[str, str]] = set()
    for section in ("packages", "packages-dev"):
        entries = data.get(section)
        if entries is None:
            continue
        if not isinstance(entries, list):
            return [], ParseIssue("composer.lock", "Packagist", f"Malformed {section} list in composer.lock.")
        for item in entries:
            if not isinstance(item, dict):
                continue
            pkg_name = item.get("name")
            version = item.get("version")
            if (
                not isinstance(pkg_name, str)
                or not isinstance(version, str)
                or _SAFE_PKG_NAME_RE.fullmatch(pkg_name) is None
            ):
                continue
            if _is_composer_platform(pkg_name) or "/" not in pkg_name:
                continue
            norm = _normalize_package_name("Packagist", pkg_name)
            cleaned_ver = _sanitize_version_spec(version)
            if cleaned_ver.startswith(("v", "V")) and len(cleaned_ver) > 1 and cleaned_ver[1].isdigit():
                cleaned_ver = cleaned_ver[1:]
            key = (norm, cleaned_ver)
            if key in seen:
                continue
            seen.add(key)
            is_exact = parse_version(cleaned_ver) is not None
            records.append(DependencyRecord(
                ecosystem="Packagist",
                name=norm,
                display_name=_sanitize_text(pkg_name),
                version_spec=cleaned_ver,
                is_exact=is_exact,
                source_file="composer.lock",
                source_kind="lockfile",
            ))
            if len(records) > MAX_DEPENDENCIES_PER_FILE:
                return [], ParseIssue(
                    "composer.lock", "Packagist", "Dependency count exceeds supported per-file limit."
                )
    return records, None


def _parse_pep508_dependency(
    raw_spec: str,
    *,
    source_file: str,
    source_kind: str,
    line: int | None,
) -> DependencyRecord | None:
    stripped = raw_spec.split(";", 1)[0].strip()
    if not stripped:
        return None
    match = _PEP508_RE.fullmatch(stripped)
    if match is None:
        return None
    display_name = _sanitize_text(match.group("name"))
    norm = _normalize_package_name("PyPI", display_name)
    rest = match.group("rest").strip()

    if not rest:
        return DependencyRecord(
            ecosystem="PyPI",
            name=norm,
            display_name=display_name,
            version_spec="*",
            is_exact=False,
            source_file=source_file,
            source_kind=source_kind,
            line=line,
        )

    if rest.startswith("@") or _URL_SCHEME_RE.search(rest):
        return DependencyRecord(
            ecosystem="PyPI",
            name=norm,
            display_name=display_name,
            version_spec="<url-reference>",
            is_exact=False,
            source_file=source_file,
            source_kind=source_kind,
            line=line,
        )

    # Strip optional outer parentheses used in some PEP 508 specs.
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1].strip()
    # Strip trailing pip --hash flags if present on the same line.
    rest = re.split(r"\s+--[A-Za-z0-9_-]+", rest, maxsplit=1)[0].strip()

    exact_match = re.fullmatch(r"(?:===|==)\s*([^\s,*]+)", rest)
    if exact_match is not None and parse_version(exact_match.group(1)) is not None:
        return DependencyRecord(
            ecosystem="PyPI",
            name=norm,
            display_name=display_name,
            version_spec=_sanitize_text(exact_match.group(1)),
            is_exact=True,
            source_file=source_file,
            source_kind=source_kind,
            line=line,
        )

    return DependencyRecord(
        ecosystem="PyPI",
        name=norm,
        display_name=display_name,
        version_spec=_sanitize_version_spec(rest),
        is_exact=False,
        source_file=source_file,
        source_kind=source_kind,
        line=line,
    )


def _parse_requirements_txt(
    path: Path,
    root: Path,
) -> tuple[list[DependencyRecord], ParseIssue | None]:
    raw, err = _read_bounded_file(path, MAX_MANIFEST_BYTES, root=root)
    if err is not None or raw is None:
        return [], ParseIssue("requirements.txt", "PyPI", err or "Unable to read requirements.txt.")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return [], ParseIssue("requirements.txt", "PyPI", "Malformed UTF-8 in requirements.txt.")

    records: list[DependencyRecord] = []
    seen: set[tuple[str, str, bool]] = set()
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        if _URL_SCHEME_RE.match(line):
            continue
        dep = _parse_pep508_dependency(
            line,
            source_file="requirements.txt",
            source_kind="manifest",
            line=line_no,
        )
        if dep is None:
            continue
        key = (dep.name, dep.version_spec, dep.is_exact)
        if key in seen:
            continue
        seen.add(key)
        records.append(dep)
        if len(records) > MAX_DEPENDENCIES_PER_FILE:
            return [], ParseIssue(
                "requirements.txt", "PyPI", "Dependency count exceeds supported per-file limit."
            )
    return records, None


def _parse_pyproject_toml(
    path: Path,
    root: Path,
) -> tuple[list[DependencyRecord], ParseIssue | None]:
    raw, err = _read_bounded_file(path, MAX_MANIFEST_BYTES, root=root)
    if err is not None or raw is None:
        return [], ParseIssue("pyproject.toml", "PyPI", err or "Unable to read pyproject.toml.")
    try:
        text = raw.decode("utf-8")
        data = tomllib.loads(text)
    except (UnicodeDecodeError, tomllib.TOMLDecodeError):
        return [], ParseIssue("pyproject.toml", "PyPI", "Malformed UTF-8 or TOML in pyproject.toml.")

    project = data.get("project")
    if not isinstance(project, dict):
        return [], None

    raw_deps: list[str] = []
    deps = project.get("dependencies")
    if deps is not None:
        if not isinstance(deps, list):
            return [], ParseIssue(
                "pyproject.toml", "PyPI", "[project].dependencies must be an array of strings."
            )
        raw_deps.extend(item for item in deps if isinstance(item, str))

    optional_deps = project.get("optional-dependencies")
    if isinstance(optional_deps, dict):
        for group_name in sorted(optional_deps):
            group_list = optional_deps[group_name]
            if isinstance(group_list, list):
                raw_deps.extend(item for item in group_list if isinstance(item, str))

    records: list[DependencyRecord] = []
    seen: set[tuple[str, str, bool]] = set()
    lines = text.splitlines()
    for raw_spec in raw_deps:
        line_no: int | None = None
        for idx, line in enumerate(lines, start=1):
            if raw_spec in line:
                line_no = idx
                break
        dep = _parse_pep508_dependency(
            raw_spec,
            source_file="pyproject.toml",
            source_kind="manifest",
            line=line_no,
        )
        if dep is None:
            continue
        key = (dep.name, dep.version_spec, dep.is_exact)
        if key in seen:
            continue
        seen.add(key)
        records.append(dep)
        if len(records) > MAX_DEPENDENCIES_PER_FILE:
            return [], ParseIssue(
                "pyproject.toml", "PyPI", "Dependency count exceeds supported per-file limit."
            )
    return records, None


def collect_inventory(root: str | Path) -> InventoryResult:
    """Deterministically collect supported dependencies and unsupported manifests from root."""
    root_path = Path(root).expanduser().resolve()
    if not root_path.is_dir():
        return InventoryResult(
            dependencies=(),
            scanned_files=(),
            unsupported_manifests=(),
            parse_issues=(ParseIssue(".", "unknown", "Project root is not an existing directory."),),
        )

    parsers = (
        ("package-lock.json", _parse_package_lock),
        ("package.json", _parse_package_json),
        ("composer.lock", _parse_composer_lock),
        ("composer.json", _parse_composer_json),
        ("requirements.txt", _parse_requirements_txt),
        ("pyproject.toml", _parse_pyproject_toml),
    )

    dependencies: list[DependencyRecord] = []
    scanned_files: list[str] = []
    parse_issues: list[ParseIssue] = []

    for filename, parser_fn in parsers:
        candidate = root_path / filename
        if not candidate.exists() and not candidate.is_symlink():
            continue
        scanned_files.append(filename)
        recs, issue = parser_fn(candidate, root_path)
        if issue is not None:
            parse_issues.append(issue)
        else:
            dependencies.extend(recs)

    unsupported: list[UnsupportedManifest] = []
    for filename, ecosystem, reason in _UNSUPPORTED_MANIFESTS:
        candidate = root_path / filename
        if candidate.exists() or candidate.is_symlink():
            unsupported.append(UnsupportedManifest(
                path=filename,
                ecosystem=ecosystem,
                reason=reason,
            ))

    dependencies.sort(key=lambda item: (
        item.ecosystem,
        item.name,
        item.source_kind,
        item.source_file,
        item.version_spec,
    ))
    return InventoryResult(
        dependencies=tuple(dependencies),
        scanned_files=tuple(sorted(scanned_files)),
        unsupported_manifests=tuple(unsupported),
        parse_issues=tuple(parse_issues),
    )


def _read_companion_sha256(advisory_path: Path) -> tuple[str | None, str | None]:
    """Read an optional <bundle>.sha256 manifest if present alongside the bundle."""
    digest_path = Path(f"{advisory_path}.sha256")
    if not digest_path.exists() and not digest_path.is_symlink():
        return None, None
    raw, err = _read_bounded_file(digest_path, 4096)
    if err is not None or raw is None:
        return None, "Companion SHA-256 manifest could not be safely read."
    try:
        content = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None, "Companion SHA-256 manifest is not valid UTF-8."
    token = content.split()[0] if content else ""
    if _SHA256_RE.fullmatch(token) is None:
        return None, "Companion SHA-256 manifest does not contain a valid SHA-256 hex digest."
    return token.lower(), None


def load_advisory_bundle(
    advisory_path: str | Path | None = None,
    *,
    expected_sha256: str | None = None,
    now: datetime | None = None,
) -> AdvisoryLoadResult:
    """Validate and load a local offline advisory bundle, failing closed on any error."""
    bundle_path = Path(advisory_path) if advisory_path is not None else DEFAULT_ADVISORY_PATH
    eval_now = _normalize_utc(now)

    if bundle_path.is_symlink():
        return AdvisoryLoadResult(
            status="untrusted_path",
            intelligence_version=None,
            generated_at=None,
            ttl_seconds=None,
            sha256=None,
            advisories=(),
            detail="Local advisory bundle path is a symlink and was rejected.",
        )
    if not bundle_path.exists():
        return AdvisoryLoadResult(
            status="missing",
            intelligence_version=None,
            generated_at=None,
            ttl_seconds=None,
            sha256=None,
            advisories=(),
            detail="Local advisory bundle file is missing.",
        )

    raw, err = _read_bounded_file(bundle_path, MAX_ADVISORY_BUNDLE_BYTES)
    if err is not None or raw is None:
        return AdvisoryLoadResult(
            status="corrupted",
            intelligence_version=None,
            generated_at=None,
            ttl_seconds=None,
            sha256=None,
            advisories=(),
            detail=err or "Local advisory bundle could not be safely read.",
        )

    actual_sha256 = hashlib.sha256(raw).hexdigest().lower()

    required_digest: str | None = None
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or _SHA256_RE.fullmatch(expected_sha256.strip()) is None:
            return AdvisoryLoadResult(
                status="hash_mismatch",
                intelligence_version=None,
                generated_at=None,
                ttl_seconds=None,
                sha256=actual_sha256,
                advisories=(),
                detail="Expected SHA-256 digest is malformed.",
            )
        required_digest = expected_sha256.strip().lower()
    else:
        companion_digest, companion_err = _read_companion_sha256(bundle_path)
        if companion_err is not None:
            return AdvisoryLoadResult(
                status="hash_mismatch",
                intelligence_version=None,
                generated_at=None,
                ttl_seconds=None,
                sha256=actual_sha256,
                advisories=(),
                detail=companion_err,
            )
        required_digest = companion_digest

    if required_digest is not None and not hmac.compare_digest(actual_sha256, required_digest):
        return AdvisoryLoadResult(
            status="hash_mismatch",
            intelligence_version=None,
            generated_at=None,
            ttl_seconds=None,
            sha256=actual_sha256,
            advisories=(),
            detail="Local advisory bundle SHA-256 digest does not match expected integrity manifest.",
        )

    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return AdvisoryLoadResult(
            status="corrupted",
            intelligence_version=None,
            generated_at=None,
            ttl_seconds=None,
            sha256=actual_sha256,
            advisories=(),
            detail="Local advisory bundle contains invalid UTF-8 or JSON.",
        )

    if not isinstance(payload, dict):
        return AdvisoryLoadResult(
            status="corrupted",
            intelligence_version=None,
            generated_at=None,
            ttl_seconds=None,
            sha256=actual_sha256,
            advisories=(),
            detail="Local advisory bundle root must be a JSON object.",
        )

    required_keys = {
        "schema_version",
        "intelligence_version",
        "generated_at",
        "ttl_seconds",
        "license",
        "sources",
        "advisories",
    }
    if not required_keys.issubset(payload):
        return AdvisoryLoadResult(
            status="corrupted",
            intelligence_version=None,
            generated_at=None,
            ttl_seconds=None,
            sha256=actual_sha256,
            advisories=(),
            detail="Local advisory bundle is missing required schema fields.",
        )

    schema_version = payload["schema_version"]
    intel_version = payload["intelligence_version"]
    generated_at_raw = payload["generated_at"]
    ttl_seconds = payload["ttl_seconds"]
    license_id = payload["license"]
    sources = payload["sources"]
    raw_advisories = payload["advisories"]

    if (
        not isinstance(schema_version, str)
        or not isinstance(intel_version, str)
        or not intel_version.strip()
        or not isinstance(license_id, str)
        or not license_id.strip()
        or isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, int)
        or ttl_seconds < 60
        or not isinstance(sources, list)
        or not sources
        or not isinstance(raw_advisories, list)
    ):
        return AdvisoryLoadResult(
            status="corrupted",
            intelligence_version=None,
            generated_at=None,
            ttl_seconds=None,
            sha256=actual_sha256,
            advisories=(),
            detail="Local advisory bundle top-level metadata failed schema validation.",
        )

    for source in sources:
        if (
            not isinstance(source, dict)
            or not isinstance(source.get("name"), str)
            or not isinstance(source.get("url"), str)
            or not isinstance(source.get("license"), str)
        ):
            return AdvisoryLoadResult(
                status="corrupted",
                intelligence_version=None,
                generated_at=None,
                ttl_seconds=None,
                sha256=actual_sha256,
                advisories=(),
                detail="Local advisory bundle sources metadata failed schema validation.",
            )

    generated_dt = _parse_utc_timestamp(generated_at_raw)
    if generated_dt is None:
        return AdvisoryLoadResult(
            status="corrupted",
            intelligence_version=None,
            generated_at=None,
            ttl_seconds=None,
            sha256=actual_sha256,
            advisories=(),
            detail="Local advisory bundle has an invalid generated_at timestamp.",
        )

    if generated_dt > eval_now + timedelta(seconds=MAX_CLOCK_SKEW_SECONDS):
        return AdvisoryLoadResult(
            status="corrupted",
            intelligence_version=intel_version,
            generated_at=generated_at_raw,
            ttl_seconds=ttl_seconds,
            sha256=actual_sha256,
            advisories=(),
            detail="Local advisory bundle generated_at timestamp is unexpectedly in the future.",
        )

    advisories: list[AdvisoryRecord] = []
    for entry in raw_advisories:
        if not isinstance(entry, dict):
            return AdvisoryLoadResult(
                status="corrupted",
                intelligence_version=intel_version,
                generated_at=generated_at_raw,
                ttl_seconds=ttl_seconds,
                sha256=actual_sha256,
                advisories=(),
                detail="Local advisory bundle contains a non-object advisory entry.",
            )
        adv_id = entry.get("id")
        ecosystem = entry.get("ecosystem")
        package = entry.get("package")
        affected_ranges = entry.get("affected_ranges")
        fixed_version = entry.get("fixed_version")
        severity = entry.get("severity")
        summary = entry.get("summary")
        references = entry.get("references")
        aliases = entry.get("aliases", [])
        category = entry.get("category", "dependency-vulnerability")

        if (
            not isinstance(adv_id, str)
            or _ADVISORY_ID_RE.fullmatch(adv_id) is None
            or not isinstance(ecosystem, str)
            or ecosystem not in SUPPORTED_ECOSYSTEMS
            or not isinstance(package, str)
            or not package.strip()
            or not isinstance(affected_ranges, list)
            or not affected_ranges
            or not all(isinstance(r, str) and parse_affected_range(r) is not None for r in affected_ranges)
            or not (fixed_version is None or (isinstance(fixed_version, str) and bool(fixed_version.strip())))
            or not isinstance(severity, str)
            or severity not in SEVERITIES
            or not isinstance(summary, str)
            or not summary.strip()
            or not isinstance(references, list)
            or not references
            or not all(isinstance(ref, str) and ref.startswith("https://") for ref in references)
            or not isinstance(aliases, list)
            or not all(isinstance(al, str) and bool(al.strip()) for al in aliases)
            or not isinstance(category, str)
            or not category.strip()
        ):
            return AdvisoryLoadResult(
                status="corrupted",
                intelligence_version=intel_version,
                generated_at=generated_at_raw,
                ttl_seconds=ttl_seconds,
                sha256=actual_sha256,
                advisories=(),
                detail="Local advisory bundle contains a malformed advisory record.",
            )

        advisories.append(AdvisoryRecord(
            id=adv_id,
            ecosystem=ecosystem,
            package=_normalize_package_name(ecosystem, package),
            affected_ranges=tuple(affected_ranges),
            fixed_version=fixed_version,
            severity=severity,
            summary=_sanitize_text(summary),
            references=tuple(references),
            aliases=tuple(aliases),
            category=_sanitize_text(category),
        ))

    age_seconds = (eval_now - generated_dt).total_seconds()
    if age_seconds > ttl_seconds:
        return AdvisoryLoadResult(
            status="stale",
            intelligence_version=intel_version,
            generated_at=generated_at_raw,
            ttl_seconds=ttl_seconds,
            sha256=actual_sha256,
            advisories=tuple(advisories),
            detail=(
                f"Local advisory bundle {intel_version} exceeded its TTL "
                f"({int(age_seconds)}s old; TTL {ttl_seconds}s)."
            ),
        )

    return AdvisoryLoadResult(
        status="ok",
        intelligence_version=intel_version,
        generated_at=generated_at_raw,
        ttl_seconds=ttl_seconds,
        sha256=actual_sha256,
        advisories=tuple(advisories),
        detail=f"Loaded verified advisory bundle {intel_version}.",
    )


def _remediation_for_dependency(dep: DependencyRecord, adv: AdvisoryRecord, confidence: str) -> str:
    fixed = adv.fixed_version
    if fixed:
        if dep.ecosystem == "npm":
            base = f"Upgrade {dep.display_name} to {fixed} or later (for example via npm install {dep.display_name}@{fixed})."
        elif dep.ecosystem == "Packagist":
            base = f"Upgrade {dep.display_name} to {fixed} or later (for example via composer require {dep.display_name}:^{fixed})."
        else:
            base = f"Upgrade {dep.display_name} to >={fixed} in {dep.source_file} and refresh pinned versions."
    else:
        base = f"Review {adv.id} for {dep.display_name} and apply vendor mitigations or replace the dependency."

    if confidence != "confirmed":
        return f"{base} Confirm the resolved version in an up-to-date lockfile."
    return base


def _status_finding(
    *,
    status: str,
    detail: str,
    created_at: str,
    severity: str,
    bundle: AdvisoryLoadResult,
    location_path: str | None = None,
    remediation: str,
) -> dict[str, object]:
    finding: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "finding_id": _deterministic_id(
            "dep-status", status, location_path or "bundle", detail
        ),
        "rule_id": RULE_ADVISORY_STATUS,
        "rule_version": RULE_VERSION,
        "title": _sanitize_text(
            "Local dependency advisory intelligence is stale"
            if status == "stale"
            else (
                f"Unable to safely parse dependency manifest {location_path}"
                if location_path is not None
                else f"Local dependency advisory intelligence is unavailable ({status})"
            )
        ),
        "description": _sanitize_text(
            f"{detail} Dependency vulnerability coverage is incomplete; zero matches must not be interpreted as clean."
        ),
        "severity": severity,
        "confidence": "requires_review",
        "scope": "codeguard",
        "category": "advisory-intelligence-status",
        "location": {"path": location_path} if location_path is not None else None,
        "evidence": [{
            "type": "advisory-bundle-status",
            "summary": _sanitize_text(detail),
        }],
        "remediation": _sanitize_text(remediation),
        "metadata": {
            "advisory_status": status,
            "intelligence_version": bundle.intelligence_version,
            "generated_at": bundle.generated_at,
            "ttl_seconds": bundle.ttl_seconds,
        },
        "created_at": created_at,
    }
    return finding


def run_dependency_inventory(
    context: ScanContext,
    *,
    advisory_path: str | Path | None = None,
    expected_sha256: str | None = None,
    now: datetime | None = None,
) -> list[dict[str, object]]:
    """Run local-only dependency inventory and advisory matching for ScanContext."""
    eval_now = _normalize_utc(now)
    created_at = _format_utc(eval_now)

    inventory = collect_inventory(context.root)
    bundle = load_advisory_bundle(
        advisory_path,
        expected_sha256=expected_sha256,
        now=eval_now,
    )

    findings: list[dict[str, object]] = []

    # Always report unsupported ecosystem manifests so they are never treated as clean.
    for item in inventory.unsupported_manifests:
        findings.append({
            "schema_version": SCHEMA_VERSION,
            "finding_id": _deterministic_id("dep-unsupported", item.ecosystem, item.path),
            "rule_id": RULE_UNSUPPORTED_ECOSYSTEM,
            "rule_version": RULE_VERSION,
            "title": _sanitize_text(
                f"Unsupported dependency ecosystem manifest detected ({item.ecosystem})"
            ),
            "description": _sanitize_text(
                f"{item.path} belongs to {item.ecosystem}, which is not scanned by CodeGuard v0.1. "
                "Zero dependency findings for this file does not imply it is free of vulnerable packages."
            ),
            "severity": "informational",
            "confidence": "requires_review",
            "scope": "codeguard",
            "category": "unsupported-dependency-ecosystem",
            "location": {"path": item.path},
            "evidence": [{
                "type": "unsupported-manifest",
                "summary": _sanitize_text(f"{item.path}: {item.reason}"),
            }],
            "remediation": (
                "Audit unsupported ecosystem manifests with an ecosystem-native vulnerability tool "
                "until deterministic parser and advisory support is added to CodeGuard."
            ),
            "metadata": {
                "ecosystem": item.ecosystem,
                "manifest_path": item.path,
                "supported_ecosystems": list(SUPPORTED_ECOSYSTEMS),
            },
            "created_at": created_at,
        })

    # Report any supported manifests that failed safe parsing.
    for issue in inventory.parse_issues:
        findings.append(_status_finding(
            status="manifest_parse_error",
            detail=f"{issue.path}: {issue.reason}",
            created_at=created_at,
            severity="low",
            bundle=bundle,
            location_path=issue.path,
            remediation=(
                f"Ensure {issue.path} is a valid, regular non-symlink file within size bounds "
                "and re-run CodeGuard."
            ),
        ))

    # Fail-safe handling of missing, untrusted, corrupted, hash-mismatched, or stale intelligence.
    if bundle.status != "ok":
        severity = "informational" if bundle.status == "stale" else "low"
        if bundle.status == "stale":
            remediation = (
                "Refresh the local Klyvex advisory bundle from a versioned release and verify its "
                "SHA-256 integrity manifest before relying on dependency scan results."
            )
        elif bundle.status == "hash_mismatch":
            remediation = (
                "Discard the modified local advisory bundle, restore a clean versioned snapshot, "
                "and verify its SHA-256 digest matches the published integrity manifest."
            )
        else:
            remediation = (
                "Restore a valid local advisory bundle under intelligence/advisories/index.json "
                "and re-run CodeGuard; do not treat missing or corrupted intelligence as clean."
            )
        findings.append(_status_finding(
            status=bundle.status,
            detail=bundle.detail,
            created_at=created_at,
            severity=severity,
            bundle=bundle,
            remediation=remediation,
        ))
        if bundle.status != "stale":
            return findings

    # Build index by (ecosystem, normalized package name).
    advisory_index: dict[tuple[str, str], list[AdvisoryRecord]] = {}
    for adv in bundle.advisories:
        advisory_index.setdefault((adv.ecosystem, adv.package), []).append(adv)

    # Lockfile resolutions take precedence over range-only manifests for the same package.
    lockfile_resolved: set[tuple[str, str]] = {
        (dep.ecosystem, dep.name)
        for dep in inventory.dependencies
        if dep.source_kind == "lockfile"
    }

    for dep in inventory.dependencies:
        if dep.source_kind == "manifest" and (dep.ecosystem, dep.name) in lockfile_resolved:
            continue
        candidates = advisory_index.get((dep.ecosystem, dep.name))
        if not candidates:
            continue
        for adv in candidates:
            matched, confidence = version_matches_advisory(
                dep.version_spec,
                is_exact=dep.is_exact,
                affected_ranges=adv.affected_ranges,
                ecosystem=dep.ecosystem,
            )
            if not matched:
                continue

            location: dict[str, object] = {"path": dep.source_file}
            if dep.line is not None and dep.line >= 1:
                location["line"] = dep.line

            evidence_summary = (
                f"{dep.ecosystem} package {dep.display_name} ({dep.version_spec}) in {dep.source_file} "
                f"matches {adv.id} affected range ({'; '.join(adv.affected_ranges)})."
                if confidence == "confirmed"
                else (
                    f"{dep.ecosystem} manifest specifier {dep.display_name} ({dep.version_spec}) in "
                    f"{dep.source_file} intersects {adv.id} affected range ({'; '.join(adv.affected_ranges)}); "
                    "verify the resolved lockfile version."
                    if confidence == "possible"
                    else (
                        f"{dep.ecosystem} manifest specifier {dep.display_name} ({dep.version_spec}) in "
                        f"{dep.source_file} cannot rule out {adv.id} ({'; '.join(adv.affected_ranges)}); "
                        "manual version verification is required."
                    )
                )
            )

            findings.append({
                "schema_version": SCHEMA_VERSION,
                "finding_id": _deterministic_id(
                    "dep-vuln",
                    adv.id,
                    dep.ecosystem,
                    dep.name,
                    dep.version_spec,
                    dep.source_file,
                ),
                "rule_id": RULE_VULNERABLE_DEP,
                "rule_version": RULE_VERSION,
                "title": _sanitize_text(
                    f"Vulnerable {dep.ecosystem} dependency {dep.display_name} ({adv.id})"
                ),
                "description": _sanitize_text(
                    f"{adv.summary} Observed in {dep.source_file} with specifier {dep.version_spec}."
                ),
                "severity": adv.severity,
                "confidence": confidence,
                "scope": "codeguard",
                "category": adv.category,
                "location": location,
                "evidence": [{
                    "type": "dependency-advisory-match",
                    "summary": _sanitize_text(evidence_summary),
                }],
                "remediation": _sanitize_text(
                    _remediation_for_dependency(dep, adv, confidence)
                ),
                "metadata": {
                    "advisory_id": adv.id,
                    "aliases": list(adv.aliases),
                    "ecosystem": dep.ecosystem,
                    "package": dep.display_name,
                    "normalized_package": dep.name,
                    "version_spec": dep.version_spec,
                    "is_exact": dep.is_exact,
                    "source_file": dep.source_file,
                    "source_kind": dep.source_kind,
                    "affected_ranges": list(adv.affected_ranges),
                    "fixed_version": adv.fixed_version,
                    "references": list(adv.references),
                    "intelligence_version": bundle.intelligence_version,
                    "advisory_bundle_stale": bundle.status == "stale",
                },
                "created_at": created_at,
            })

    return findings


def scanner(
    advisory_path: str | Path | None = None,
    *,
    expected_sha256: str | None = None,
    now: datetime | None = None,
) -> Scanner:
    """Create a CodeGuard Scanner compatible with ScannerRegistry."""
    def _run(context: ScanContext) -> Iterable[Mapping[str, object]]:
        return run_dependency_inventory(
            context,
            advisory_path=advisory_path,
            expected_sha256=expected_sha256,
            now=now,
        )

    return Scanner("dependency-inventory", _run)
