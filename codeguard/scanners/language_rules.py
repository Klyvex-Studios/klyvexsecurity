# SPDX-License-Identifier: MPL-2.0
"""Deterministic, bounded language- and framework-aware CodeGuard security rules.

All rules in this module are experimental and default-off until promoted under
``docs/rules/V0_1_RULE_PACK.md`` and ``docs/RULE_SPECIFICATION.md``. Findings
represent bounded static observations within explicitly supported languages and
frameworks, never universal proof of security or vulnerability.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from codeguard.core import (
    SCHEMA_VERSION,
    SENSITIVE_TEXT,
    CodeGuardError,
    ScanContext,
    Scanner,
    validate_finding,
)

MAX_FILE_BYTES = 256 * 1024
MAX_FILES_SCANNED = 5_000
CREATED_AT = "2026-12-16T00:00:00Z"

SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "vendor",
        "__pycache__",
        ".venv",
        "venv",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

PHP_EXTENSIONS = frozenset({".php", ".phtml"})
JS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".jsx"})
TS_EXTENSIONS = frozenset({".ts", ".mts", ".cts", ".tsx"})
SUPPORTED_CODE_EXTENSIONS = PHP_EXTENSIONS | JS_EXTENSIONS | TS_EXTENSIONS

_DEV_PATH_TOKENS = frozenset(
    {"local", "dev", "development", "localhost", "debug", "example", "sample"}
)
_DEV_ENV_GUARD_RE = re.compile(
    r"(?i)(?:NODE_ENV|APP_ENV|ENVIRONMENT|isProd|isProduction|environment\s*\(\s*['\"](?:local|dev|development|production)['\"])"
)

_SENSITIVE_ROUTE_RE = re.compile(
    r"(?i)(?:^|/)(?:login|signin|sign-in|auth|authenticate|token|oauth/token|"
    r"forgot-password|password/email|password/reset|reset-password|recover|"
    r"otp|verify-otp|2fa|mfa|register|signup|sign-up|admin)(?:/|$)"
)
_HIGH_SENSITIVE_ROUTE_RE = re.compile(
    r"(?i)(?:^|/)(?:login|signin|sign-in|auth|authenticate|token|oauth/token|"
    r"forgot-password|password/email|password/reset|reset-password|recover|"
    r"otp|verify-otp|2fa|mfa)(?:/|$)"
)
_STATELESS_WEBHOOK_ROUTE_RE = re.compile(
    r"(?i)(?:^|/)(?:webhook|webhooks|stripe|github-webhook|callback|health|healthz|ping)(?:/|$)"
)


@dataclass(frozen=True)
class RuleMetadata:
    """Explicit language, framework, and experimental gating metadata for a rule."""

    rule_id: str
    version: str
    name: str
    category: str
    languages: tuple[str, ...]
    frameworks: tuple[str, ...]
    default_severity: str
    default_confidence: str
    enabled_by_default: bool = False
    experimental: bool = True
    coverage_limits: str = ""
    framework_required: bool = False


RULE_CATALOG: dict[str, RuleMetadata] = {
    "KLY-SESSION-001": RuleMetadata(
        rule_id="KLY-SESSION-001",
        version="0.1.0",
        name="Insecure session cookie or configuration",
        category="session-security",
        languages=("php", "javascript", "typescript"),
        frameworks=("laravel", "express", "generic-php"),
        default_severity="high",
        default_confidence="confirmed",
        enabled_by_default=False,
        experimental=True,
        coverage_limits=(
            "Evaluates static Laravel config/session.php, Express session middleware "
            "options, and direct PHP ini_set/session_set_cookie_params calls; runtime "
            "environment overrides and external proxy cookie flags are not observed."
        ),
    ),
    "KLY-SESSION-002": RuleMetadata(
        rule_id="KLY-SESSION-002",
        version="0.1.0",
        name="Weak session lifecycle handling",
        category="session-security",
        languages=("php", "javascript", "typescript"),
        frameworks=("laravel", "express", "generic-php"),
        default_severity="high",
        default_confidence="likely",
        enabled_by_default=False,
        experimental=True,
        coverage_limits=(
            "Inspects bounded single-file login/logout handlers for session rotation "
            "and invalidation calls; cross-file custom auth wrappers are not traced."
        ),
    ),
    "KLY-FILE-001": RuleMetadata(
        rule_id="KLY-FILE-001",
        version="0.1.0",
        name="Unsafe file-upload handling",
        category="file-handling",
        languages=("php", "javascript", "typescript"),
        frameworks=("laravel", "express", "generic-php"),
        default_severity="high",
        default_confidence="likely",
        enabled_by_default=False,
        experimental=True,
        coverage_limits=(
            "Evaluates local PHP upload sinks and Express multer configurations; "
            "external validation services, object storage policies, and web server "
            "execution restrictions are outside static scope."
        ),
    ),
    "KLY-FILE-002": RuleMetadata(
        rule_id="KLY-FILE-002",
        version="0.1.0",
        name="User-controlled filesystem or path-traversal risk",
        category="file-handling",
        languages=("php", "javascript", "typescript"),
        frameworks=("laravel", "express", "generic-php", "generic-node"),
        default_severity="high",
        default_confidence="likely",
        enabled_by_default=False,
        experimental=True,
        coverage_limits=(
            "Tracks direct and bounded short-path local variables from request inputs "
            "to filesystem APIs; whole-program interprocedural taint analysis is not claimed."
        ),
    ),
    "KLY-SQL-001": RuleMetadata(
        rule_id="KLY-SQL-001",
        version="0.1.0",
        name="Untrusted input reaches dynamic SQL without parameterization",
        category="sql-injection",
        languages=("php", "javascript", "typescript"),
        frameworks=("laravel", "express", "generic-php", "generic-node"),
        default_severity="high",
        default_confidence="likely",
        enabled_by_default=False,
        experimental=True,
        coverage_limits=(
            "Inspects bounded direct and short-path SQL string concatenation or "
            "interpolation into PDO, MySQLi, Laravel DB, and Node query sinks; "
            "cross-module query builders and ORM internals are not fully traced."
        ),
    ),
    "KLY-XSS-001": RuleMetadata(
        rule_id="KLY-XSS-001",
        version="0.1.0",
        name="Untrusted input reaches HTML output without adequate escaping",
        category="xss",
        languages=("php", "javascript", "typescript"),
        frameworks=("laravel", "express", "generic-php"),
        default_severity="high",
        default_confidence="likely",
        enabled_by_default=False,
        experimental=True,
        coverage_limits=(
            "Evaluates direct and short-path PHP output, Blade raw interpolation, and "
            "Express response sinks; custom template helpers and client-side DOM flows "
            "are outside v0.1 scope."
        ),
    ),
    "KLY-CSRF-001": RuleMetadata(
        rule_id="KLY-CSRF-001",
        version="0.1.0",
        name="Missing or weak detectable CSRF protection",
        category="csrf",
        languages=("php", "javascript", "typescript"),
        frameworks=("laravel", "express"),
        default_severity="high",
        default_confidence="likely",
        enabled_by_default=False,
        experimental=True,
        coverage_limits=(
            "Supported strictly for explicitly detected Laravel and Express adapters. "
            "Generic PHP and Node projects without recognized framework evidence are "
            "reported as unsupported rather than guessed vulnerable."
        ),
        framework_required=True,
    ),
    "KLY-RATE-001": RuleMetadata(
        rule_id="KLY-RATE-001",
        version="0.1.0",
        name="Sensitive route lacks detectable application-level rate limiting",
        category="rate-limiting",
        languages=("php", "javascript", "typescript"),
        frameworks=("laravel", "express"),
        default_severity="medium",
        default_confidence="requires_review",
        enabled_by_default=False,
        experimental=True,
        coverage_limits=(
            "Supported strictly for explicitly detected Laravel and Express adapters. "
            "Upstream reverse proxies, WAFs, CDNs, or API gateways may enforce rate "
            "limits outside static project visibility; confidence is capped below confirmed."
        ),
        framework_required=True,
    ),
    "KLY-CODE-001": RuleMetadata(
        rule_id="KLY-CODE-001",
        version="0.1.0",
        name="Suspicious dynamic-execution or backdoor-like construct",
        category="dynamic-execution",
        languages=("php", "javascript", "typescript"),
        frameworks=("generic-php", "generic-node", "laravel", "express"),
        default_severity="high",
        default_confidence="likely",
        enabled_by_default=False,
        experimental=True,
        coverage_limits=(
            "Requires both a dangerous execution primitive and a strengthening signal "
            "(untrusted input or decoding/obfuscation chain) within bounded local scope "
            "to reduce false positives on benign build or utility scripts."
        ),
    ),
}


@dataclass(frozen=True)
class _SourceFile:
    rel_path: str
    language: str
    is_blade: bool
    raw: str
    stripped: str
    lines: tuple[str, ...]
    stripped_lines: tuple[str, ...]


def _sanitize_text(text: str, *, max_len: int = 240) -> str:
    """Remove control/format characters and redact any credential-like fragments."""
    cleaned = "".join(
        " " if unicodedata.category(ch) in ("Cc", "Cf") else ch
        for ch in text
    )
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    cleaned = SENSITIVE_TEXT.sub("<redacted>", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def _line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _col_for_offset(text: str, offset: int) -> int:
    last_nl = text.rfind("\n", 0, offset)
    return (offset - last_nl) if last_nl != -1 else (offset + 1)


def _strip_comments_preserve_lines(source: str, language: str, *, is_blade: bool = False) -> str:
    """Strip comments while preserving line count and avoiding string literals."""
    n = len(source)
    out: list[str] = []
    i = 0
    in_quote: str | None = None

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if in_quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue

        if is_blade and source[i : i + 4] == "{{--":
            end = source.find("--}}", i + 4)
            end = n if end == -1 else end + 4
            for k in range(i, end):
                out.append("\n" if source[k] == "\n" else " ")
            i = end
            continue

        if ch in ("'", '"') or (language in ("javascript", "typescript") and ch == "`"):
            in_quote = ch
            out.append(ch)
            i += 1
            continue

        if ch == "/" and nxt == "/":
            end = source.find("\n", i + 2)
            end = n if end == -1 else end
            out.append(" " * (end - i))
            i = end
            continue

        if ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            end = n if end == -1 else end + 2
            for k in range(i, end):
                out.append("\n" if source[k] == "\n" else " ")
            i = end
            continue

        if language == "php" and ch == "#" and nxt != "[":
            end = source.find("\n", i + 1)
            end = n if end == -1 else end
            out.append(" " * (end - i))
            i = end
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _read_bounded_text(path: Path) -> str | None:
    """Safely read a regular, non-symlink UTF-8 text file within MAX_FILE_BYTES."""
    try:
        if path.is_symlink() or not path.is_file():
            return None
        size = path.stat().st_size
        if size > MAX_FILE_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if len(raw) > MAX_FILE_BYTES or b"\x00" in raw:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _language_for_path(path: Path) -> tuple[str, bool] | None:
    name_lower = path.name.lower()
    if name_lower.endswith(".blade.php"):
        return ("php", True)
    suffix = path.suffix.lower()
    if suffix in PHP_EXTENSIONS:
        return ("php", False)
    if suffix in JS_EXTENSIONS:
        return ("javascript", False)
    if suffix in TS_EXTENSIONS:
        return ("typescript", False)
    return None


def _iter_project_files(
    root: Path,
    staged_paths: tuple[str, ...] = (),
) -> list[_SourceFile]:
    """Enumerate bounded, non-symlink supported source files deterministically."""
    try:
        resolved_root = root.resolve(strict=True)
    except OSError:
        return []
    if not resolved_root.is_dir():
        return []

    candidate_paths: list[tuple[str, Path]] = []
    if staged_paths:
        for rel in sorted(set(staged_paths)):
            rel_obj = Path(rel)
            if rel_obj.is_absolute() or ".." in rel_obj.parts:
                continue
            if any(part in SKIP_DIRS for part in rel_obj.parts[:-1]):
                continue
            full = resolved_root / rel_obj
            if full.is_symlink():
                continue
            try:
                resolved_file = full.resolve(strict=True)
            except OSError:
                continue
            if not resolved_file.is_relative_to(resolved_root):
                continue
            if _language_for_path(resolved_file) is None:
                continue
            candidate_paths.append((rel_obj.as_posix(), resolved_file))
    else:
        for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
            )
            for filename in sorted(filenames):
                full = Path(dirpath) / filename
                if full.is_symlink():
                    continue
                if _language_for_path(full) is None:
                    continue
                rel = full.relative_to(resolved_root).as_posix()
                candidate_paths.append((rel, full))
                if len(candidate_paths) >= MAX_FILES_SCANNED:
                    break
            if len(candidate_paths) >= MAX_FILES_SCANNED:
                break

    sources: list[_SourceFile] = []
    for rel_posix, full in sorted(candidate_paths, key=lambda pair: pair[0]):
        lang_info = _language_for_path(full)
        if lang_info is None:
            continue
        language, is_blade = lang_info
        text = _read_bounded_text(full)
        if text is None:
            continue
        stripped = _strip_comments_preserve_lines(text, language, is_blade=is_blade)
        sources.append(
            _SourceFile(
                rel_path=rel_posix,
                language=language,
                is_blade=is_blade,
                raw=text,
                stripped=stripped,
                lines=tuple(text.splitlines()),
                stripped_lines=tuple(stripped.splitlines()),
            )
        )
    return sources


def _read_json_manifest(path: Path) -> dict[str, object] | None:
    text = _read_bounded_text(path)
    if text is None:
        return None
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def detect_frameworks(root: Path) -> dict[str, tuple[str, ...]]:
    """Detect explicitly supported web frameworks from bounded project evidence.

    Returns a mapping of recognized framework name (``"laravel"``, ``"express"``)
    to deterministic evidence tags. Generic PHP or Node projects without explicit
    framework evidence return an empty dict.
    """
    try:
        resolved_root = Path(root).resolve(strict=True)
    except OSError:
        return {}
    if not resolved_root.is_dir():
        return {}

    laravel_evidence: list[str] = []
    express_evidence: list[str] = []

    composer = _read_json_manifest(resolved_root / "composer.json")
    if composer is not None:
        for section in ("require", "require-dev"):
            deps = composer.get(section)
            if isinstance(deps, dict):
                if "laravel/framework" in deps:
                    laravel_evidence.append(f"composer.json:{section}:laravel/framework")
                elif "illuminate/foundation" in deps:
                    laravel_evidence.append(f"composer.json:{section}:illuminate/foundation")

    artisan = resolved_root / "artisan"
    if artisan.is_file() and not artisan.is_symlink():
        if (
            (resolved_root / "config" / "session.php").is_file()
            or (resolved_root / "routes" / "web.php").is_file()
            or (resolved_root / "app" / "Http").is_dir()
        ):
            laravel_evidence.append("artisan+laravel-layout")

    pkg = _read_json_manifest(resolved_root / "package.json")
    if pkg is not None:
        for section in ("dependencies", "devDependencies"):
            deps = pkg.get(section)
            if isinstance(deps, dict) and "express" in deps:
                express_evidence.append(f"package.json:{section}:express")

    if not laravel_evidence or not express_evidence:
        for src in _iter_project_files(resolved_root):
            if src.language == "php" and not laravel_evidence:
                if re.search(
                    r"Illuminate\\(?:Foundation\\Http\\Middleware\\VerifyCsrfToken|"
                    r"Support\\Facades\\Route|Http\\Request)",
                    src.stripped,
                ):
                    laravel_evidence.append(f"php-namespace:{src.rel_path}")
            elif src.language in ("javascript", "typescript") and not express_evidence:
                if re.search(
                    r"""(?:require\s*\(\s*['"]express['"]\s*\)|from\s+['"]express['"])""",
                    src.stripped,
                ):
                    express_evidence.append(f"js-import:{src.rel_path}")
            if laravel_evidence and express_evidence:
                break

    detected: dict[str, tuple[str, ...]] = {}
    if laravel_evidence:
        detected["laravel"] = tuple(sorted(set(laravel_evidence)))
    if express_evidence:
        detected["express"] = tuple(sorted(set(express_evidence)))
    return detected


def unsupported_framework_rules(
    root: Path,
    enabled_rules: Iterable[str] | None = None,
) -> dict[str, str]:
    """Return framework-specific rules that are unsupported/not applicable for root."""
    selected = _resolve_enabled_rules(enabled_rules)
    frameworks = detect_frameworks(root)
    report: dict[str, str] = {}
    for rule_id in selected:
        meta = RULE_CATALOG[rule_id]
        if meta.framework_required and not any(fw in frameworks for fw in meta.frameworks):
            supported_list = ", ".join(meta.frameworks)
            report[rule_id] = (
                f"Unsupported or not applicable: requires an explicitly detected "
                f"framework ({supported_list}); no supported framework evidence found."
            )
    return report


def _resolve_enabled_rules(enabled_rules: Iterable[str] | None) -> tuple[str, ...]:
    if enabled_rules is None:
        return tuple(RULE_CATALOG.keys())
    selected: list[str] = []
    seen: set[str] = set()
    for rule_id in enabled_rules:
        if not isinstance(rule_id, str) or rule_id not in RULE_CATALOG:
            raise CodeGuardError("Unknown language rule ID requested.")
        if rule_id not in seen:
            seen.add(rule_id)
            selected.append(rule_id)
    return tuple(selected)


def _is_dev_only_path(rel_path: str) -> bool:
    tokens = set(re.split(r"[/._-]+", rel_path.lower()))
    return bool(tokens.intersection(_DEV_PATH_TOKENS))


def _has_dev_env_guard(lines: tuple[str, ...], line_no: int) -> bool:
    start = max(0, line_no - 4)
    end = min(len(lines), line_no + 1)
    window = " ".join(lines[start:end])
    return bool(_DEV_ENV_GUARD_RE.search(window))


def _make_finding(
    *,
    rule_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    rel_path: str,
    line: int,
    column: int | None,
    evidence: list[dict[str, object]],
    remediation: str,
    language: str,
    framework: str,
    discriminator: str,
    extra_metadata: dict[str, object] | None = None,
) -> dict[str, object]:
    meta = RULE_CATALOG[rule_id]
    if rule_id == "KLY-RATE-001" and confidence == "confirmed":
        raise CodeGuardError("KLY-RATE-001 confidence must never be confirmed.")

    digest = hashlib.sha256(
        f"{rule_id}|{rel_path}|{line}|{discriminator}".encode("utf-8")
    ).hexdigest()[:20]

    location: dict[str, object] = {"path": _sanitize_text(rel_path), "line": max(1, line)}
    if column is not None and column >= 1:
        location["column"] = column

    sanitized_evidence: list[dict[str, object]] = []
    for item in evidence:
        entry: dict[str, object] = {
            "type": _sanitize_text(str(item["type"]), max_len=64),
            "summary": _sanitize_text(str(item["summary"]), max_len=240),
        }
        if item.get("redacted"):
            entry["redacted"] = True
            if "value" in item:
                entry["value"] = "<redacted>"
        elif "value" in item and not isinstance(item["value"], str):
            entry["value"] = item["value"]
        sanitized_evidence.append(entry)

    metadata: dict[str, object] = {
        "language": language,
        "framework": framework,
        "experimental": meta.experimental,
        "enabled_by_default": meta.enabled_by_default,
        "coverage_limits": _sanitize_text(meta.coverage_limits, max_len=320),
    }
    if extra_metadata:
        for key, value in extra_metadata.items():
            if isinstance(value, str):
                metadata[key] = _sanitize_text(value, max_len=240)
            elif isinstance(value, list):
                metadata[key] = [
                    _sanitize_text(v, max_len=160) if isinstance(v, str) else v
                    for v in value
                ]
            else:
                metadata[key] = value

    raw_finding: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "finding_id": f"lang-{rule_id.lower()}-{digest}",
        "rule_id": rule_id,
        "rule_version": meta.version,
        "title": _sanitize_text(title, max_len=160),
        "description": _sanitize_text(description, max_len=360),
        "severity": severity,
        "confidence": confidence,
        "scope": "codeguard",
        "category": meta.category,
        "location": location,
        "evidence": sanitized_evidence,
        "remediation": _sanitize_text(remediation, max_len=320),
        "metadata": metadata,
        "created_at": CREATED_AT,
    }
    return validate_finding(raw_finding)


# ---------------------------------------------------------------------------
# Rule 1: KLY-SESSION-001 — Insecure session cookie / configuration
# ---------------------------------------------------------------------------

_LARAVEL_SESSION_SETTING_RE = re.compile(
    r"""['"](secure|http_only|same_site)['"]\s*=>\s*([^\r\n,]+)""",
    re.IGNORECASE,
)
_PHP_INI_SESSION_RE = re.compile(
    r"""ini_set\s*\(\s*['"](session\.cookie_secure|session\.cookie_httponly|session\.use_only_cookies)['"]\s*,\s*([^)]+)\)""",
    re.IGNORECASE,
)
_PHP_COOKIE_PARAMS_ARRAY_RE = re.compile(
    r"""session_set_cookie_params\s*\(\s*\[([^\]]*)\]""",
    re.IGNORECASE | re.DOTALL,
)
_PHP_COOKIE_PARAMS_POS_RE = re.compile(
    r"""session_set_cookie_params\s*\(([^[\]()]+)\)""",
    re.IGNORECASE,
)
_EXPRESS_SESSION_COOKIE_RE = re.compile(
    r"""\bcookie\s*:\s*\{([^{}]*)\}""",
    re.IGNORECASE | re.DOTALL,
)


def _check_session_001(
    files: list[_SourceFile],
    frameworks: dict[str, tuple[str, ...]],
) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    remediation = (
        "Set session cookies with secure transport (secure=true), httpOnly=true, "
        "and a restrictive SameSite policy (Lax or Strict) in production configuration."
    )

    for src in files:
        if _is_dev_only_path(src.rel_path):
            continue

        if src.language == "php":
            is_laravel_session_cfg = (
                src.rel_path.endswith("config/session.php")
                or (
                    "laravel" in frameworks
                    and "session" in src.rel_path.lower()
                    and "'driver'" in src.stripped
                )
            )
            if is_laravel_session_cfg:
                secure_explicit_true = bool(
                    re.search(
                        r"""['"]secure['"]\s*=>\s*(?:true\b|env\s*\([^,]+,\s*true\s*\))""",
                        src.stripped,
                        re.IGNORECASE,
                    )
                )
                for match in _LARAVEL_SESSION_SETTING_RE.finditer(src.stripped):
                    key = match.group(1).lower()
                    val_raw = match.group(2).strip()
                    line_no = _line_for_offset(src.stripped, match.start())
                    col_no = _col_for_offset(src.stripped, match.start())
                    if _has_dev_env_guard(src.stripped_lines, line_no):
                        continue

                    if key in ("secure", "http_only"):
                        is_hardcoded_false = bool(re.match(r"^false\b", val_raw, re.IGNORECASE))
                        is_env_false = bool(
                            re.search(r"env\s*\([^,]+,\s*false\s*\)", val_raw, re.IGNORECASE)
                        )
                        if not (is_hardcoded_false or is_env_false):
                            continue
                        confidence = "confirmed" if is_hardcoded_false else "likely"
                        prop_label = "Secure" if key == "secure" else "HttpOnly"
                        findings.append(
                            _make_finding(
                                rule_id="KLY-SESSION-001",
                                title=f"Laravel session cookie {prop_label} flag is disabled",
                                description=(
                                    f"Laravel session configuration sets '{key}' to false, "
                                    f"weakening session cookie protection in production deployments."
                                ),
                                severity="high",
                                confidence=confidence,
                                rel_path=src.rel_path,
                                line=line_no,
                                column=col_no,
                                evidence=[
                                    {
                                        "type": "framework-config",
                                        "summary": f"Laravel session config sets '{key}' to false at line {line_no}.",
                                        "redacted": True,
                                        "value": "<redacted>",
                                    }
                                ],
                                remediation=remediation,
                                language="php",
                                framework="laravel",
                                discriminator=f"laravel-{key}",
                                extra_metadata={"setting": key},
                            )
                        )
                    elif key == "same_site":
                        is_none = bool(re.match(r"""^['"]none['"]""", val_raw, re.IGNORECASE))
                        is_null = bool(re.match(r"^null\b", val_raw, re.IGNORECASE))
                        if is_null or (is_none and not secure_explicit_true):
                            findings.append(
                                _make_finding(
                                    rule_id="KLY-SESSION-001",
                                    title="Laravel session cookie SameSite policy is permissive or unset",
                                    description=(
                                        "Laravel session configuration disables SameSite protection "
                                        "by setting 'same_site' to null or 'none' without enforced Secure transport."
                                    ),
                                    severity="medium",
                                    confidence="confirmed",
                                    rel_path=src.rel_path,
                                    line=line_no,
                                    column=col_no,
                                    evidence=[
                                        {
                                            "type": "framework-config",
                                            "summary": f"Laravel session config sets 'same_site' to permissive value at line {line_no}.",
                                            "redacted": True,
                                            "value": "<redacted>",
                                        }
                                    ],
                                    remediation=remediation,
                                    language="php",
                                    framework="laravel",
                                    discriminator="laravel-same_site",
                                    extra_metadata={"setting": "same_site"},
                                )
                            )

            # Generic PHP ini_set session directives
            for match in _PHP_INI_SESSION_RE.finditer(src.stripped):
                directive = match.group(1).lower()
                val = match.group(2).strip().strip("'\"").lower()
                if val not in ("0", "false", "off", ""):
                    continue
                line_no = _line_for_offset(src.stripped, match.start())
                col_no = _col_for_offset(src.stripped, match.start())
                if _has_dev_env_guard(src.stripped_lines, line_no):
                    continue
                findings.append(
                    _make_finding(
                        rule_id="KLY-SESSION-001",
                        title=f"PHP session directive '{directive}' is explicitly disabled",
                        description=(
                            f"Direct ini_set disables '{directive}', weakening PHP session "
                            "cookie transport or script-access protections."
                        ),
                        severity="high",
                        confidence="confirmed",
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "config-setting",
                                "summary": f"PHP ini_set disables '{directive}' at line {line_no}.",
                                "redacted": True,
                                "value": "<redacted>",
                            }
                        ],
                        remediation=remediation,
                        language="php",
                        framework="laravel" if "laravel" in frameworks else "generic-php",
                        discriminator=f"php-ini-{directive}",
                        extra_metadata={"setting": directive},
                    )
                )

            # Generic PHP session_set_cookie_params([...])
            for match in _PHP_COOKIE_PARAMS_ARRAY_RE.finditer(src.stripped):
                body = match.group(1)
                base_offset = match.start()
                line_no = _line_for_offset(src.stripped, base_offset)
                if _has_dev_env_guard(src.stripped_lines, line_no):
                    continue
                for flag_match in re.finditer(
                    r"""['"](secure|httponly)['"]\s*=>\s*false\b""",
                    body,
                    re.IGNORECASE,
                ):
                    flag = flag_match.group(1).lower()
                    f_line = _line_for_offset(src.stripped, match.start(1) + flag_match.start())
                    findings.append(
                        _make_finding(
                            rule_id="KLY-SESSION-001",
                            title=f"PHP session_set_cookie_params disables '{flag}'",
                            description=(
                                f"session_set_cookie_params explicitly configures '{flag}' as false."
                            ),
                            severity="high",
                            confidence="confirmed",
                            rel_path=src.rel_path,
                            line=f_line,
                            column=_col_for_offset(src.stripped, match.start(1) + flag_match.start()),
                            evidence=[
                                {
                                    "type": "config-setting",
                                    "summary": f"session_set_cookie_params sets '{flag}' => false at line {f_line}.",
                                    "redacted": True,
                                    "value": "<redacted>",
                                }
                            ],
                            remediation=remediation,
                            language="php",
                            framework="generic-php",
                            discriminator=f"php-cookie-params-arr-{flag}",
                            extra_metadata={"setting": flag},
                        )
                    )

            # Generic PHP positional session_set_cookie_params(lifetime, path, domain, secure, httponly)
            for match in _PHP_COOKIE_PARAMS_POS_RE.finditer(src.stripped):
                args = [a.strip() for a in match.group(1).split(",")]
                line_no = _line_for_offset(src.stripped, match.start())
                if _has_dev_env_guard(src.stripped_lines, line_no):
                    continue
                for idx, flag in ((3, "secure"), (4, "httponly")):
                    if len(args) > idx and args[idx].lower() in ("false", "0"):
                        findings.append(
                            _make_finding(
                                rule_id="KLY-SESSION-001",
                                title=f"PHP session_set_cookie_params disables '{flag}'",
                                description=(
                                    f"Positional session_set_cookie_params call sets '{flag}' to false."
                                ),
                                severity="high",
                                confidence="confirmed",
                                rel_path=src.rel_path,
                                line=line_no,
                                column=_col_for_offset(src.stripped, match.start()),
                                evidence=[
                                    {
                                        "type": "config-setting",
                                        "summary": f"session_set_cookie_params disables '{flag}' at line {line_no}.",
                                        "redacted": True,
                                        "value": "<redacted>",
                                    }
                                ],
                                remediation=remediation,
                                language="php",
                                framework="generic-php",
                                discriminator=f"php-cookie-params-pos-{flag}",
                                extra_metadata={"setting": flag},
                            )
                        )

        elif src.language in ("javascript", "typescript"):
            uses_session_mw = bool(
                re.search(
                    r"""(?:express-session|cookie-session|\bsession\s*\(\s*\{)""",
                    src.stripped,
                )
            )
            if not uses_session_mw:
                continue
            for match in _EXPRESS_SESSION_COOKIE_RE.finditer(src.stripped):
                body = match.group(1)
                block_line = _line_for_offset(src.stripped, match.start())
                if _has_dev_env_guard(src.stripped_lines, block_line):
                    continue
                secure_is_true = bool(
                    re.search(r"\bsecure\s*:\s*(?:true\b|process\.env)", body)
                )
                for flag_match in re.finditer(
                    r"\b(secure|httpOnly)\s*:\s*false\b", body
                ):
                    flag = flag_match.group(1)
                    f_line = _line_for_offset(src.stripped, match.start(1) + flag_match.start())
                    if _has_dev_env_guard(src.stripped_lines, f_line):
                        continue
                    findings.append(
                        _make_finding(
                            rule_id="KLY-SESSION-001",
                            title=f"Express session cookie disables '{flag}'",
                            description=(
                                f"Express session middleware configures cookie.{flag} as false "
                                "without an environment guard."
                            ),
                            severity="high",
                            confidence="confirmed",
                            rel_path=src.rel_path,
                            line=f_line,
                            column=_col_for_offset(src.stripped, match.start(1) + flag_match.start()),
                            evidence=[
                                {
                                    "type": "framework-config",
                                    "summary": f"Express session cookie sets '{flag}: false' at line {f_line}.",
                                    "redacted": True,
                                    "value": "<redacted>",
                                }
                            ],
                            remediation=remediation,
                            language=src.language,
                            framework="express",
                            discriminator=f"express-{flag}",
                            extra_metadata={"setting": flag},
                        )
                    )
                ss_match = re.search(
                    r"""\bsameSite\s*:\s*(['"]none['"]|false\b)""",
                    body,
                    re.IGNORECASE,
                )
                if ss_match and (ss_match.group(1).lower() == "false" or not secure_is_true):
                    s_line = _line_for_offset(src.stripped, match.start(1) + ss_match.start())
                    findings.append(
                        _make_finding(
                            rule_id="KLY-SESSION-001",
                            title="Express session cookie uses permissive SameSite setting",
                            description=(
                                "Express session cookie sets sameSite to 'none' or false without "
                                "an explicit Secure cookie flag."
                            ),
                            severity="medium",
                            confidence="confirmed",
                            rel_path=src.rel_path,
                            line=s_line,
                            column=_col_for_offset(src.stripped, match.start(1) + ss_match.start()),
                            evidence=[
                                {
                                    "type": "framework-config",
                                    "summary": f"Express session cookie uses permissive sameSite at line {s_line}.",
                                    "redacted": True,
                                    "value": "<redacted>",
                                }
                            ],
                            remediation=remediation,
                            language=src.language,
                            framework="express",
                            discriminator="express-sameSite",
                            extra_metadata={"setting": "sameSite"},
                        )
                    )

    return findings


# ---------------------------------------------------------------------------
# Helper: brace-balanced block extraction for bounded function/handler analysis
# ---------------------------------------------------------------------------

def _extract_call_args(text: str, open_paren_idx: int) -> tuple[str, int]:
    """Return (inside_args, end_idx_after_close_paren) for balanced parentheses."""
    n = len(text)
    if open_paren_idx >= n or text[open_paren_idx] != "(":
        return ("", open_paren_idx)
    depth = 0
    in_quote: str | None = None
    i = open_paren_idx
    while i < n:
        ch = text[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return (text[open_paren_idx + 1 : i], i + 1)
        i += 1
    return (text[open_paren_idx + 1 : n], n)


def _extract_brace_block(text: str, open_brace_idx: int) -> tuple[int, int]:
    """Return (start, end) indices of a brace-delimited block, respecting quotes."""
    n = len(text)
    depth = 0
    in_quote: str | None = None
    i = open_brace_idx
    while i < n:
        ch = text[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return (open_brace_idx, i + 1)
        i += 1
    return (open_brace_idx, n)


# ---------------------------------------------------------------------------
# Rule 2: KLY-SESSION-002 — Weak session lifecycle handling
# ---------------------------------------------------------------------------

_PHP_FUNC_HEADER_RE = re.compile(
    r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*(?::\s*[^{]+)?\{",
    re.IGNORECASE,
)
_JS_ROUTE_OR_FUNC_RE = re.compile(
    r"""(?:\b(?:app|router)\.(?:post|get|delete|all)\s*\(\s*['"]([^'"]+)['"][^{]*\{|\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{)""",
    re.IGNORECASE,
)

_LOGIN_NAME_RE = re.compile(r"(?i)(?:login|signin|sign_in|authenticate|do_login|handle_login)")
_LOGOUT_NAME_RE = re.compile(r"(?i)(?:logout|signout|sign_out|handle_logout)")


def _check_session_002(
    files: list[_SourceFile],
    frameworks: dict[str, tuple[str, ...]],
) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    remediation_login = (
        "Regenerate the session identifier immediately after successful authentication "
        "(e.g., session_regenerate_id(true), $request->session()->regenerate(), or req.session.regenerate())."
    )
    remediation_logout = (
        "Invalidate and destroy the server-side session on logout "
        "(e.g., session_destroy(), $request->session()->invalidate(), or req.session.destroy())."
    )

    for src in files:
        if src.language == "php" and not src.is_blade:
            fw = "laravel" if "laravel" in frameworks else "generic-php"
            blocks: list[tuple[str, int, str]] = []
            for m in _PHP_FUNC_HEADER_RE.finditer(src.stripped):
                fname = m.group(1)
                b_start, b_end = _extract_brace_block(src.stripped, m.end() - 1)
                blocks.append((fname, m.start(), src.stripped[b_start:b_end]))
            if not blocks:
                blocks.append((Path(src.rel_path).stem, 0, src.stripped))

            for name, start_off, body in blocks:
                line_no = _line_for_offset(src.stripped, start_off)
                has_php_login_signal = bool(
                    re.search(
                        r"(?:\$_SESSION\s*\[[^\]]+\]\s*=|Auth::(?:attempt|login|loginUsingId)\s*\(|\$request->session\(\)->put\s*\()",
                        body,
                    )
                )
                is_login = bool(_LOGIN_NAME_RE.search(name)) or bool(
                    re.search(r"(?:Auth::attempt\s*\(|password_verify\s*\()", body)
                )
                if is_login and has_php_login_signal:
                    has_regen = bool(
                        re.search(
                            r"(?:session_regenerate_id\s*\(|->\s*regenerate\s*\(|Session::regenerate\s*\()",
                            body,
                        )
                    )
                    if not has_regen:
                        findings.append(
                            _make_finding(
                                rule_id="KLY-SESSION-002",
                                title="Authentication flow lacks session identifier regeneration",
                                description=(
                                    "Detected a login or authentication flow that establishes "
                                    "session state without a visible session ID rotation call, "
                                    "creating session-fixation exposure."
                                ),
                                severity="high",
                                confidence="likely",
                                rel_path=src.rel_path,
                                line=line_no,
                                column=_col_for_offset(src.stripped, start_off),
                                evidence=[
                                    {
                                        "type": "missing-control",
                                        "summary": f"PHP auth handler '{name}' sets session state without session regeneration.",
                                        "redacted": True,
                                        "value": "<redacted>",
                                    }
                                ],
                                remediation=remediation_login,
                                language="php",
                                framework=fw,
                                discriminator=f"php-login-no-regen-{name}",
                                extra_metadata={"missing_controls": ["session_regeneration"]},
                            )
                        )

                is_logout = bool(_LOGOUT_NAME_RE.search(name)) or bool(
                    re.search(r"Auth::logout\s*\(", body)
                )
                touches_session = bool(
                    re.search(r"(?:\$_SESSION|Auth::logout\s*\(|\$request->session\s*\()", body)
                )
                if is_logout and touches_session:
                    has_destroy = bool(
                        re.search(
                            r"(?:session_destroy\s*\(|->\s*invalidate\s*\(|Session::invalidate\s*\()",
                            body,
                        )
                    )
                    if not has_destroy:
                        findings.append(
                            _make_finding(
                                rule_id="KLY-SESSION-002",
                                title="Logout flow does not invalidate or destroy the session",
                                description=(
                                    "Detected a logout flow that modifies session state without "
                                    "calling session_destroy() or session()->invalidate()."
                                ),
                                severity="medium",
                                confidence="likely",
                                rel_path=src.rel_path,
                                line=line_no,
                                column=_col_for_offset(src.stripped, start_off),
                                evidence=[
                                    {
                                        "type": "missing-control",
                                        "summary": f"PHP logout handler '{name}' lacks session_destroy/invalidate.",
                                        "redacted": True,
                                        "value": "<redacted>",
                                    }
                                ],
                                remediation=remediation_logout,
                                language="php",
                                framework=fw,
                                discriminator=f"php-logout-no-destroy-{name}",
                                extra_metadata={"missing_controls": ["session_invalidation"]},
                            )
                        )

        elif src.language in ("javascript", "typescript"):
            fw = "express" if "express" in frameworks else "generic-node"
            for m in _JS_ROUTE_OR_FUNC_RE.finditer(src.stripped):
                label = m.group(1) or m.group(2) or ""
                b_start, b_end = _extract_brace_block(src.stripped, m.end() - 1)
                body = src.stripped[b_start:b_end]
                line_no = _line_for_offset(src.stripped, m.start())

                if _LOGIN_NAME_RE.search(label) and re.search(
                    r"\breq\.session\.[A-Za-z_$][A-Za-z0-9_$]*\s*=", body
                ):
                    if not re.search(r"\breq\.session\.regenerate\s*\(", body):
                        findings.append(
                            _make_finding(
                                rule_id="KLY-SESSION-002",
                                title="Express login handler lacks req.session.regenerate()",
                                description=(
                                    "Express login handler assigns authenticated state to "
                                    "req.session without regenerating the session identifier."
                                ),
                                severity="high",
                                confidence="likely",
                                rel_path=src.rel_path,
                                line=line_no,
                                column=_col_for_offset(src.stripped, m.start()),
                                evidence=[
                                    {
                                        "type": "missing-control",
                                        "summary": f"Express login handler '{label}' mutates req.session without req.session.regenerate().",
                                        "redacted": True,
                                        "value": "<redacted>",
                                    }
                                ],
                                remediation=remediation_login,
                                language=src.language,
                                framework=fw,
                                discriminator=f"express-login-no-regen-{label}",
                                extra_metadata={"missing_controls": ["session_regeneration"]},
                            )
                        )

                if _LOGOUT_NAME_RE.search(label) and re.search(r"\breq\.session\b", body):
                    if not re.search(r"\breq\.session\.destroy\s*\(", body):
                        findings.append(
                            _make_finding(
                                rule_id="KLY-SESSION-002",
                                title="Express logout handler lacks req.session.destroy()",
                                description=(
                                    "Express logout handler clears properties on req.session "
                                    "without destroying the server-side session."
                                ),
                                severity="medium",
                                confidence="likely",
                                rel_path=src.rel_path,
                                line=line_no,
                                column=_col_for_offset(src.stripped, m.start()),
                                evidence=[
                                    {
                                        "type": "missing-control",
                                        "summary": f"Express logout handler '{label}' lacks req.session.destroy().",
                                        "redacted": True,
                                        "value": "<redacted>",
                                    }
                                ],
                                remediation=remediation_logout,
                                language=src.language,
                                framework=fw,
                                discriminator=f"express-logout-no-destroy-{label}",
                                extra_metadata={"missing_controls": ["session_invalidation"]},
                            )
                        )

    return findings


# ---------------------------------------------------------------------------
# Rule 3: KLY-FILE-001 — Unsafe file-upload handling
# ---------------------------------------------------------------------------

_PHP_UPLOAD_SINK_RE = re.compile(
    r"(?:move_uploaded_file\s*\(|->\s*move\s*\([^)]*getClientOriginalName|->\s*storeAs\s*\([^)]*getClientOriginalName)",
    re.IGNORECASE,
)
_PHP_PUBLIC_DIR_RE = re.compile(
    r"""(?i)(?:['"][^'"]*(?:public|www|htdocs|webroot|uploads)[^'"]*['"]|public_path\s*\()"""
)
_PHP_PRIVATE_DIR_RE = re.compile(
    r"""(?i)(?:private|storage_path\s*\(\s*['"]app/private|/var/lib|/var/data)"""
)


def _check_file_001(
    files: list[_SourceFile],
    frameworks: dict[str, tuple[str, ...]],
) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    remediation = (
        "Validate uploaded file MIME type and size server-side, store files outside "
        "web-accessible/executable directories, and assign generated opaque filenames."
    )

    for src in files:
        if src.language == "php" and not src.is_blade:
            fw = "laravel" if "laravel" in frameworks else "generic-php"
            for match in _PHP_UPLOAD_SINK_RE.finditer(src.stripped):
                line_no = _line_for_offset(src.stripped, match.start())
                col_no = _col_for_offset(src.stripped, match.start())
                text = src.stripped

                uses_client_name = bool(
                    re.search(
                        r"""(?:\$_FILES\s*\[[^\]]+\]\s*\[\s*['"]name['"]\s*\]|getClientOriginalName\s*\()""",
                        text,
                    )
                )
                uses_opaque_name = bool(
                    re.search(
                        r"(?:random_bytes|bin2hex|uniqid|Str::uuid|Str::random|hash_file|sha1_file|md5_file|uuid)",
                        text,
                    )
                )
                # Inspect destination argument region around the sink
                sink_window = text[max(0, match.start() - 320) : min(len(text), match.start() + 260)]
                client_name_in_sink = bool(
                    re.search(
                        r"""(?:\$_FILES\s*\[[^\]]+\]\s*\[\s*['"]name['"]\s*\]|getClientOriginalName\s*\()""",
                        sink_window,
                    )
                ) or (uses_client_name and not uses_opaque_name)

                public_dest = bool(_PHP_PUBLIC_DIR_RE.search(sink_window)) and not bool(
                    _PHP_PRIVATE_DIR_RE.search(sink_window)
                )
                has_type_val = bool(
                    re.search(
                        r"""(?:finfo_file|finfo_open|mime_content_type|exif_imagetype|getimagesize|\bmimes:|mimetypes:|in_array\s*\([^)]*mime)""",
                        text,
                        re.IGNORECASE,
                    )
                )
                has_size_val = bool(
                    re.search(
                        r"""(?:\$_FILES\s*\[[^\]]+\]\s*\[\s*['"]size['"]\s*\]|\bmax:[0-9]+|getSize\s*\()""",
                        text,
                        re.IGNORECASE,
                    )
                )

                missing: list[str] = []
                if client_name_in_sink:
                    missing.append("opaque_generated_filename")
                if public_dest:
                    missing.append("non_public_storage_directory")
                if not has_type_val:
                    missing.append("server_side_type_validation")
                if not has_size_val:
                    missing.append("file_size_limit")

                if not missing:
                    continue
                if not client_name_in_sink and not public_dest and has_type_val:
                    continue

                severity = (
                    "critical"
                    if (client_name_in_sink and public_dest and not has_type_val)
                    else "high"
                )
                confidence = "confirmed" if (client_name_in_sink and public_dest) else "likely"
                findings.append(
                    _make_finding(
                        rule_id="KLY-FILE-001",
                        title="Unsafe PHP file upload handling detected",
                        description=(
                            "File upload sink lacks one or more critical protections: "
                            + ", ".join(missing)
                            + "."
                        ),
                        severity=severity,
                        confidence=confidence,
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "missing-control",
                                "summary": f"Upload sink at line {line_no} missing controls: {', '.join(missing)}.",
                                "redacted": True,
                                "value": "<redacted>",
                            }
                        ],
                        remediation=remediation,
                        language="php",
                        framework=fw,
                        discriminator="php-upload",
                        extra_metadata={"missing_controls": missing},
                    )
                )

        elif src.language in ("javascript", "typescript"):
            if "multer" not in src.stripped:
                continue
            fw = "express" if "express" in frameworks else "generic-node"
            multer_match = re.search(r"\bmulter\s*\(", src.stripped)
            if multer_match is None:
                continue
            line_no = _line_for_offset(src.stripped, multer_match.start())
            col_no = _col_for_offset(src.stripped, multer_match.start())
            text = src.stripped

            uses_original_name = bool(
                re.search(r"\bfile\.originalname\b", text)
                and not re.search(r"(?:randomBytes|randomUUID|uuidv4|crypto\.random)", text)
            )
            public_dest = bool(
                re.search(
                    r"""(?i)(?:dest|destination)\s*[:(][^;\n]*(?:public|static|www|htdocs|uploads)""",
                    text,
                )
            ) and not bool(re.search(r"(?i)private", text))
            has_type_val = bool(re.search(r"\bfileFilter\b", text))
            has_size_val = bool(
                re.search(r"\blimits\s*:\s*\{[^}]*\bfileSize\b", text, re.DOTALL)
            )

            missing = []
            if uses_original_name:
                missing.append("opaque_generated_filename")
            if public_dest:
                missing.append("non_public_storage_directory")
            if not has_type_val:
                missing.append("server_side_type_validation")
            if not has_size_val:
                missing.append("file_size_limit")

            if not missing:
                continue
            if not uses_original_name and not public_dest and has_type_val and has_size_val:
                continue

            severity = (
                "critical"
                if (uses_original_name and public_dest and not has_type_val)
                else "high"
            )
            confidence = "confirmed" if (uses_original_name and public_dest) else "likely"
            findings.append(
                _make_finding(
                    rule_id="KLY-FILE-001",
                    title="Unsafe Express multer file upload configuration detected",
                    description=(
                        "Multer upload configuration lacks one or more critical protections: "
                        + ", ".join(missing)
                        + "."
                    ),
                    severity=severity,
                    confidence=confidence,
                    rel_path=src.rel_path,
                    line=line_no,
                    column=col_no,
                    evidence=[
                        {
                            "type": "missing-control",
                            "summary": f"Multer configuration at line {line_no} missing controls: {', '.join(missing)}.",
                            "redacted": True,
                            "value": "<redacted>",
                        }
                    ],
                    remediation=remediation,
                    language=src.language,
                    framework=fw,
                    discriminator="express-multer",
                    extra_metadata={"missing_controls": missing},
                )
            )

    return findings


# ---------------------------------------------------------------------------
# Bounded local taint helper (1-2 hops within a file)
# ---------------------------------------------------------------------------

_PHP_UNTRUSTED_RE = re.compile(
    r"""(?:\$_(?:GET|POST|REQUEST|COOKIE)\s*\[|\$request->(?:input|query|get|post)\s*\()"""
)
_JS_UNTRUSTED_RE = re.compile(
    r"""\breq\.(?:query|params|body|cookies)\b"""
)
_PHP_SAFE_CAST_RE = re.compile(r"(?:\(\s*(?:int|integer|float|bool)\s*\)|intval\s*\(|floatval\s*\()")
_JS_SAFE_CAST_RE = re.compile(r"\b(?:Number|parseInt|parseFloat)\s*\(")


def _collect_php_tainted_vars(text: str) -> set[str]:
    tainted: set[str] = set()
    assign_re = re.compile(r"(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);")
    assignments = list(assign_re.finditer(text))
    for _ in range(3):
        changed = False
        for m in assignments:
            var = m.group(1)
            rhs = m.group(2)
            if var in tainted:
                continue
            if _PHP_SAFE_CAST_RE.search(rhs):
                continue
            if _PHP_UNTRUSTED_RE.search(rhs):
                tainted.add(var)
                changed = True
                continue
            if any(re.search(rf"{re.escape(tv)}\b", rhs) for tv in tainted):
                tainted.add(var)
                changed = True
        if not changed:
            break
    return tainted


def _collect_js_tainted_vars(text: str) -> set[str]:
    tainted: set[str] = set()
    assign_re = re.compile(
        r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]+)"
    )
    destruct_re = re.compile(
        r"\b(?:const|let|var)\s*\{\s*([^}]+)\s*\}\s*=\s*req\.(?:query|params|body|cookies)\b"
    )
    for dm in destruct_re.finditer(text):
        for part in dm.group(1).split(","):
            piece = part.split(":")[-1].split("=")[0].strip()
            if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", piece):
                tainted.add(piece)

    assignments = list(assign_re.finditer(text))
    for _ in range(3):
        changed = False
        for m in assignments:
            var = m.group(1)
            rhs = m.group(2)
            if var in tainted:
                continue
            if _JS_SAFE_CAST_RE.search(rhs):
                continue
            if _JS_UNTRUSTED_RE.search(rhs):
                tainted.add(var)
                changed = True
                continue
            if any(re.search(rf"\b{re.escape(tv)}\b", rhs) for tv in tainted):
                tainted.add(var)
                changed = True
        if not changed:
            break
    return tainted


def _expr_uses_php_taint(expr: str, tainted: set[str]) -> tuple[bool, bool]:
    """Return (is_tainted, is_direct_input)."""
    if _PHP_SAFE_CAST_RE.search(expr):
        return (False, False)
    if _PHP_UNTRUSTED_RE.search(expr):
        return (True, True)
    for tv in tainted:
        if re.search(rf"{re.escape(tv)}\b", expr):
            return (True, False)
    return (False, False)


def _expr_uses_js_taint(expr: str, tainted: set[str]) -> tuple[bool, bool]:
    """Return (is_tainted, is_direct_input)."""
    if _JS_SAFE_CAST_RE.search(expr):
        return (False, False)
    if _JS_UNTRUSTED_RE.search(expr):
        return (True, True)
    for tv in tainted:
        if re.search(rf"\b{re.escape(tv)}\b", expr):
            return (True, False)
    return (False, False)


# ---------------------------------------------------------------------------
# Rule 4: KLY-FILE-002 — User-controlled filesystem / path-traversal risk
# ---------------------------------------------------------------------------

_PHP_FS_CALL_RE = re.compile(
    r"\b(file_get_contents|file_put_contents|readfile|fopen|file|unlink|rmdir|rename|copy|"
    r"include|include_once|require|require_once)\s*(?:(\()|\s+([^;]+);)",
    re.IGNORECASE,
)
_JS_FS_CALL_RE = re.compile(
    r"\b((?:fs(?:\.promises)?\.(?:readFileSync|readFile|writeFileSync|writeFile|"
    r"unlinkSync|unlink|rmSync|rm|appendFileSync|appendFile|createReadStream))|"
    r"(?:res\.(?:sendFile|download)))\s*\(",
)
_PHP_WRITE_DELETE_SINKS = frozenset(
    {"file_put_contents", "unlink", "rmdir", "rename", "copy", "include", "include_once", "require", "require_once"}
)
_JS_WRITE_DELETE_SINKS = frozenset(
    {
        "fs.writeFile", "fs.writeFileSync", "fs.promises.writeFile",
        "fs.unlink", "fs.unlinkSync", "fs.promises.unlink",
        "fs.rm", "fs.rmSync", "fs.promises.rm",
        "fs.appendFile", "fs.appendFileSync",
    }
)


def _has_php_path_containment(text: str) -> bool:
    has_realpath_check = bool(
        re.search(r"\brealpath\s*\(", text)
        and re.search(r"(?:str_starts_with\s*\(|strpos\s*\([^;]+===\s*0|substr\s*\()", text)
    )
    has_allowlist = bool(
        re.search(
            r"(?:in_array\s*\([^;]+,\s*true\s*\)|array_key_exists\s*\(|isset\s*\(\s*\$allowed)",
            text,
            re.IGNORECASE,
        )
    )
    return has_realpath_check or has_allowlist


def _has_js_path_containment(text: str) -> bool:
    has_resolve_check = bool(
        re.search(r"(?:path\.resolve\s*\(|realpath(?:Sync)?\s*\()", text)
        and re.search(r"\.startsWith\s*\(", text)
    )
    has_allowlist = bool(
        re.search(
            r"(?:ALLOWED[A-Za-z0-9_]*\s*(?:\[|\.has\s*\(|\.includes\s*\()|Object\.prototype\.hasOwnProperty\.call\s*\()",
            text,
        )
    )
    return has_resolve_check or has_allowlist


def _check_file_002(
    files: list[_SourceFile],
    frameworks: dict[str, tuple[str, ...]],
) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    remediation = (
        "Canonicalize paths with realpath()/path.resolve() and verify containment within "
        "an intended base directory (str_starts_with/startsWith), or map opaque IDs via an explicit allowlist."
    )

    for src in files:
        if src.language == "php" and not src.is_blade:
            if _has_php_path_containment(src.stripped):
                continue
            tainted = _collect_php_tainted_vars(src.stripped)
            fw = "laravel" if "laravel" in frameworks else "generic-php"
            for m in _PHP_FS_CALL_RE.finditer(src.stripped):
                sink = m.group(1).lower()
                if m.group(2) == "(":
                    args, _ = _extract_call_args(src.stripped, m.start(2))
                else:
                    args = m.group(3) or ""
                arg_list = _split_top_level_args(args)
                first_arg = arg_list[0] if arg_list else args
                is_tainted, _ = _expr_uses_php_taint(first_arg, tainted)
                if not is_tainted:
                    continue
                line_no = _line_for_offset(src.stripped, m.start())
                col_no = _col_for_offset(src.stripped, m.start())
                severity = "high" if sink in _PHP_WRITE_DELETE_SINKS else "medium"
                findings.append(
                    _make_finding(
                        rule_id="KLY-FILE-002",
                        title=f"User-controlled input reaches PHP filesystem sink '{sink}'",
                        description=(
                            f"Untrusted request input flows into '{sink}' without a recognized "
                            "canonicalization plus base-directory containment or allowlist check."
                        ),
                        severity=severity,
                        confidence="likely",
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "static-pattern",
                                "summary": f"Untrusted input reaches PHP filesystem API '{sink}' at line {line_no} without containment check.",
                                "redacted": True,
                                "value": "<redacted>",
                            }
                        ],
                        remediation=remediation,
                        language="php",
                        framework=fw,
                        discriminator=f"php-fs-{sink}",
                        extra_metadata={"sink": sink},
                    )
                )

        elif src.language in ("javascript", "typescript"):
            if _has_js_path_containment(src.stripped):
                continue
            tainted = _collect_js_tainted_vars(src.stripped)
            fw = "express" if "express" in frameworks else "generic-node"
            for m in _JS_FS_CALL_RE.finditer(src.stripped):
                sink = m.group(1)
                args, _ = _extract_call_args(src.stripped, m.end() - 1)
                arg_list = _split_top_level_args(args)
                first_arg = arg_list[0] if arg_list else args
                is_tainted, _ = _expr_uses_js_taint(first_arg, tainted)
                if not is_tainted:
                    continue
                line_no = _line_for_offset(src.stripped, m.start())
                col_no = _col_for_offset(src.stripped, m.start())
                severity = "high" if sink in _JS_WRITE_DELETE_SINKS else "medium"
                findings.append(
                    _make_finding(
                        rule_id="KLY-FILE-002",
                        title=f"User-controlled input reaches Node filesystem sink '{sink}'",
                        description=(
                            f"Untrusted request input flows into '{sink}' without recognized "
                            "path.resolve()/realpath() plus startsWith() containment or allowlist."
                        ),
                        severity=severity,
                        confidence="likely",
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "static-pattern",
                                "summary": f"Untrusted input reaches Node filesystem API '{sink}' at line {line_no} without containment check.",
                                "redacted": True,
                                "value": "<redacted>",
                            }
                        ],
                        remediation=remediation,
                        language=src.language,
                        framework=fw,
                        discriminator=f"js-fs-{sink}",
                        extra_metadata={"sink": sink},
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Rule 5: KLY-SQL-001 — Untrusted input reaches dynamic SQL
# ---------------------------------------------------------------------------

_PHP_SQL_SINK_RE = re.compile(
    r"(?:(\$[A-Za-z_][A-Za-z0-9_]*->(?:query|exec|prepare))|(mysqli_query)|(DB::(?:select|statement|raw|unprepared)))\s*\(",
    re.IGNORECASE,
)
_JS_SQL_SINK_RE = re.compile(
    r"\b([A-Za-z_$][A-Za-z0-9_$]*\.(?:query|execute|raw))\s*\(",
)
_SQL_KEYWORD_RE = re.compile(
    r"(?i)\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|DROP|ALTER|CREATE)\b"
)


def _split_top_level_args(arg_str: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_quote: str | None = None
    i = 0
    while i < len(arg_str):
        ch = arg_str[i]
        if in_quote is not None:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(arg_str):
                buf.append(arg_str[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf).strip())
    return parts


def _is_dynamic_php_sql_expr(expr: str, tainted: set[str]) -> tuple[bool, bool]:
    """Check if a PHP SQL argument dynamically interpolates/concatenates untrusted input."""
    stripped = expr.strip()
    # A single-quoted static SQL string with no concatenation is safe (even with ?/:param).
    if re.fullmatch(r"'[^']*'", stripped):
        return (False, False)
    # Direct concatenation or double-quoted interpolation
    has_concat_or_interp = (
        "." in stripped
        or ('"' in stripped and "$" in stripped)
    )
    if has_concat_or_interp:
        is_tainted, is_direct = _expr_uses_php_taint(stripped, tainted)
        if is_tainted:
            return (True, is_direct)
    # Or a single tainted variable holding a dynamically constructed SQL string
    if re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", stripped) and stripped in tainted:
        return (True, False)
    return (False, False)


def _is_dynamic_js_sql_expr(expr: str, tainted: set[str]) -> tuple[bool, bool]:
    """Check if a JS SQL argument dynamically interpolates/concatenates untrusted input."""
    stripped = expr.strip()
    if re.fullmatch(r"(?:'[^']*'|\"[^\"]*\")", stripped):
        return (False, False)
    has_template_interp = "`" in stripped and "${" in stripped
    has_concat = "+" in stripped
    if has_template_interp or has_concat:
        is_tainted, is_direct = _expr_uses_js_taint(stripped, tainted)
        if is_tainted:
            return (True, is_direct)
    if re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", stripped) and stripped in tainted:
        return (True, False)
    return (False, False)


def _check_sql_001(
    files: list[_SourceFile],
    frameworks: dict[str, tuple[str, ...]],
) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    remediation = (
        "Use parameterized prepared statements or query-builder bindings (? or $1 / :name "
        "placeholders) instead of concatenating or interpolating untrusted input into SQL."
    )

    for src in files:
        if src.language == "php" and not src.is_blade:
            tainted = _collect_php_tainted_vars(src.stripped)
            fw = "laravel" if "laravel" in frameworks else "generic-php"
            for m in _PHP_SQL_SINK_RE.finditer(src.stripped):
                sink = m.group(1) or m.group(2) or m.group(3) or "sql"
                raw_args, _ = _extract_call_args(src.stripped, m.end() - 1)
                args = _split_top_level_args(raw_args)
                if not args:
                    continue
                sql_arg = args[1] if sink.lower() == "mysqli_query" and len(args) >= 2 else args[0]
                is_vuln, is_direct = _is_dynamic_php_sql_expr(sql_arg, tainted)
                if not is_vuln:
                    continue
                # Verify SQL context either in expression or file
                if not _SQL_KEYWORD_RE.search(sql_arg) and not _SQL_KEYWORD_RE.search(src.stripped):
                    continue
                line_no = _line_for_offset(src.stripped, m.start())
                col_no = _col_for_offset(src.stripped, m.start())
                findings.append(
                    _make_finding(
                        rule_id="KLY-SQL-001",
                        title="Dynamic SQL constructed from untrusted PHP input",
                        description=(
                            f"Untrusted input is concatenated or interpolated into SQL executed "
                            f"by '{sink}' without parameter binding."
                        ),
                        severity="critical" if is_direct else "high",
                        confidence="confirmed" if is_direct else "likely",
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "static-pattern",
                                "summary": f"Untrusted input flows into dynamic SQL via '{sink}' at line {line_no}.",
                                "redacted": True,
                                "value": "<redacted>",
                            }
                        ],
                        remediation=remediation,
                        language="php",
                        framework=fw,
                        discriminator=f"php-sql-{sink}",
                        extra_metadata={"sink": sink},
                    )
                )

        elif src.language in ("javascript", "typescript"):
            tainted = _collect_js_tainted_vars(src.stripped)
            fw = "express" if "express" in frameworks else "generic-node"
            for m in _JS_SQL_SINK_RE.finditer(src.stripped):
                sink = m.group(1)
                raw_args, _ = _extract_call_args(src.stripped, m.end() - 1)
                args = _split_top_level_args(raw_args)
                if not args:
                    continue
                sql_arg = args[0]
                is_vuln, is_direct = _is_dynamic_js_sql_expr(sql_arg, tainted)
                if not is_vuln:
                    continue
                if not _SQL_KEYWORD_RE.search(sql_arg) and not _SQL_KEYWORD_RE.search(src.stripped):
                    continue
                line_no = _line_for_offset(src.stripped, m.start())
                col_no = _col_for_offset(src.stripped, m.start())
                findings.append(
                    _make_finding(
                        rule_id="KLY-SQL-001",
                        title="Dynamic SQL constructed from untrusted Node input",
                        description=(
                            f"Untrusted request input is concatenated or interpolated into SQL "
                            f"executed by '{sink}' without parameterized placeholders."
                        ),
                        severity="critical" if is_direct else "high",
                        confidence="confirmed" if is_direct else "likely",
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "static-pattern",
                                "summary": f"Untrusted input flows into dynamic SQL via '{sink}' at line {line_no}.",
                                "redacted": True,
                                "value": "<redacted>",
                            }
                        ],
                        remediation=remediation,
                        language=src.language,
                        framework=fw,
                        discriminator=f"js-sql-{sink}",
                        extra_metadata={"sink": sink},
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Rule 6: KLY-XSS-001 — Untrusted input reaches HTML output without escaping
# ---------------------------------------------------------------------------

_PHP_OUTPUT_RE = re.compile(
    r"(?:\b(echo|print)\s+([^;]+);|<\?=\s*([^?]+)\?>)",
    re.IGNORECASE,
)
_PHP_ESCAPE_RE = re.compile(
    r"\b(?:htmlspecialchars|htmlentities|urlencode|rawurlencode|json_encode|intval|floatval|e)\s*\(",
    re.IGNORECASE,
)
_BLADE_RAW_RE = re.compile(r"\{!!\s*(.+?)\s*!!\}")
_BLADE_SAFE_RE = re.compile(
    r"\b(?:e|htmlspecialchars|htmlentities|Purifier::clean|clean)\s*\(",
    re.IGNORECASE,
)
_JS_HTML_SINK_RE = re.compile(r"\bres\.(send|write|end)\s*\(")
_JS_ESCAPE_RE = re.compile(
    r"\b(?:escapeHtml|escape|encode|he\.encode|DOMPurify\.sanitize|xss|validator\.escape|JSON\.stringify)\s*\("
)


def _check_xss_001(
    files: list[_SourceFile],
    frameworks: dict[str, tuple[str, ...]],
) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    remediation = (
        "Apply context-appropriate HTML encoding (e.g., htmlspecialchars($val, ENT_QUOTES, 'UTF-8'), "
        "Blade {{ ... }} auto-escaping, or a vetted HTML encoder/JSON response)."
    )

    for src in files:
        if src.language == "php" and src.is_blade:
            for m in _BLADE_RAW_RE.finditer(src.stripped):
                expr = m.group(1)
                if _BLADE_SAFE_RE.search(expr):
                    continue
                if not re.search(
                    r"(?:\$request->(?:input|query|get|post)|request\s*\(|\$_(?:GET|POST|REQUEST|COOKIE))",
                    expr,
                ):
                    continue
                line_no = _line_for_offset(src.stripped, m.start())
                col_no = _col_for_offset(src.stripped, m.start())
                findings.append(
                    _make_finding(
                        rule_id="KLY-XSS-001",
                        title="Unescaped Blade raw output renders untrusted request input",
                        description=(
                            "Blade template outputs untrusted request data inside raw {!! ... !!} "
                            "delimiters, bypassing automatic HTML escaping."
                        ),
                        severity="high",
                        confidence="likely",
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "static-pattern",
                                "summary": f"Blade raw output '{{!! ... !!}}' renders request input at line {line_no}.",
                                "redacted": True,
                                "value": "<redacted>",
                            }
                        ],
                        remediation=remediation,
                        language="php",
                        framework="laravel",
                        discriminator="blade-raw-output",
                        extra_metadata={"sink": "blade-raw"},
                    )
                )

        elif src.language == "php":
            is_json_response = bool(
                re.search(r"Content-Type:\s*application/json", src.stripped, re.IGNORECASE)
            )
            if is_json_response:
                continue
            tainted = _collect_php_tainted_vars(src.stripped)
            fw = "laravel" if "laravel" in frameworks else "generic-php"
            for m in _PHP_OUTPUT_RE.finditer(src.stripped):
                sink = (m.group(1) or "<?=").lower()
                expr = (m.group(2) if m.group(2) is not None else m.group(3) or "").strip()
                if _PHP_ESCAPE_RE.search(expr):
                    continue
                is_tainted, _ = _expr_uses_php_taint(expr, tainted)
                if not is_tainted:
                    continue
                line_no = _line_for_offset(src.stripped, m.start())
                col_no = _col_for_offset(src.stripped, m.start())
                findings.append(
                    _make_finding(
                        rule_id="KLY-XSS-001",
                        title=f"Unescaped untrusted input written via PHP '{sink}'",
                        description=(
                            f"Untrusted request input reaches PHP output construct '{sink}' "
                            "without a recognized HTML escaping function."
                        ),
                        severity="high",
                        confidence="likely",
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "static-pattern",
                                "summary": f"Untrusted input written directly via PHP '{sink}' at line {line_no} without escaping.",
                                "redacted": True,
                                "value": "<redacted>",
                            }
                        ],
                        remediation=remediation,
                        language="php",
                        framework=fw,
                        discriminator=f"php-xss-{sink}",
                        extra_metadata={"sink": sink},
                    )
                )

        elif src.language in ("javascript", "typescript"):
            tainted = _collect_js_tainted_vars(src.stripped)
            fw = "express" if "express" in frameworks else "generic-node"
            for m in _JS_HTML_SINK_RE.finditer(src.stripped):
                sink = f"res.{m.group(1)}"
                expr, _ = _extract_call_args(src.stripped, m.end() - 1)
                expr = expr.strip()
                if _JS_ESCAPE_RE.search(expr):
                    continue
                is_tainted, _ = _expr_uses_js_taint(expr, tainted)
                if not is_tainted:
                    continue
                line_no = _line_for_offset(src.stripped, m.start())
                col_no = _col_for_offset(src.stripped, m.start())
                findings.append(
                    _make_finding(
                        rule_id="KLY-XSS-001",
                        title=f"Unescaped untrusted input written via Express '{sink}'",
                        description=(
                            f"Untrusted request input reaches Express '{sink}' without recognized "
                            "HTML escaping or structured JSON serialization."
                        ),
                        severity="high",
                        confidence="likely",
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "static-pattern",
                                "summary": f"Untrusted input sent via Express '{sink}' at line {line_no} without escaping.",
                                "redacted": True,
                                "value": "<redacted>",
                            }
                        ],
                        remediation=remediation,
                        language=src.language,
                        framework=fw,
                        discriminator=f"express-xss-{sink}",
                        extra_metadata={"sink": sink},
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# Rule 7: KLY-CSRF-001 — Missing or weak CSRF protection (framework-only)
# ---------------------------------------------------------------------------

_LARAVEL_CSRF_EXCEPT_RE = re.compile(
    r"(?:\$except\s*=\s*\[([^\]]*)\]|validateCsrfTokens\s*\(\s*except\s*:\s*\[([^\]]*)\])",
    re.DOTALL,
)
_LARAVEL_SENSITIVE_CSRF_EXCLUSION_RE = re.compile(
    r"(?i)^/?(?:admin|account|settings|profile|transfer|users|checkout|payments|billing|orders|login)(?:/\*|/.*|$)"
)
_EXPRESS_STATE_CHANGING_ROUTE_RE = re.compile(
    r"""\b(?:app|router)\.(post|put|patch|delete)\s*\(\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
_EXPRESS_COOKIE_SESSION_RE = re.compile(
    r"""(?:express-session|cookie-session|cookie-parser|\breq\.session\b|passport\.session)"""
)
_EXPRESS_CSRF_MW_RE = re.compile(
    r"""(?:csurf|csrf-csrf|doubleCsrf|doubleCsrfProtection|csrfProtection|lusca\.csrf|tiny-csrf|csrf-sync|csrfSynchronisedProtection|verifyCsrf|csrfMiddleware)"""
)


def _check_csrf_001(
    files: list[_SourceFile],
    frameworks: dict[str, tuple[str, ...]],
) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    if not ("laravel" in frameworks or "express" in frameworks):
        return findings

    remediation = (
        "Enable framework CSRF middleware for browser-cookie state-changing routes, "
        "remove wildcard or broad state-changing exclusions, and verify equivalent "
        "integrity checks for stateless webhook endpoints."
    )

    if "laravel" in frameworks:
        for src in files:
            if src.language != "php" or src.is_blade:
                continue
            is_csrf_file = (
                "VerifyCsrfToken" in src.stripped
                or "validateCsrfTokens" in src.stripped
                or src.rel_path.endswith("VerifyCsrfToken.php")
            )
            if not is_csrf_file:
                continue
            for m in _LARAVEL_CSRF_EXCEPT_RE.finditer(src.stripped):
                body = m.group(1) if m.group(1) is not None else (m.group(2) or "")
                entries = re.findall(r"""['"]([^'"]+)['"]""", body)
                for entry in entries:
                    normalized = entry.strip()
                    if _STATELESS_WEBHOOK_ROUTE_RE.search(normalized) or normalized.startswith("api/"):
                        continue
                    is_wildcard = normalized in ("*", "/*")
                    is_broad = bool(_LARAVEL_SENSITIVE_CSRF_EXCLUSION_RE.match(normalized))
                    if not (is_wildcard or is_broad):
                        continue
                    line_no = _line_for_offset(src.stripped, m.start())
                    col_no = _col_for_offset(src.stripped, m.start())
                    findings.append(
                        _make_finding(
                            rule_id="KLY-CSRF-001",
                            title="Laravel CSRF middleware contains unsafe route exclusion",
                            description=(
                                f"Laravel CSRF exclusion list bypasses protection for '{normalized}', "
                                "exposing state-changing browser routes to cross-site request forgery."
                            ),
                            severity="high",
                            confidence="confirmed",
                            rel_path=src.rel_path,
                            line=line_no,
                            column=col_no,
                            evidence=[
                                {
                                    "type": "framework-config",
                                    "summary": f"Laravel CSRF $except includes unsafe exclusion '{normalized}' at line {line_no}.",
                                    "redacted": True,
                                    "value": "<redacted>",
                                }
                            ],
                            remediation=remediation,
                            language="php",
                            framework="laravel",
                            discriminator=f"laravel-csrf-except-{normalized}",
                            extra_metadata={"exclusion_pattern": normalized},
                        )
                    )

    if "express" in frameworks:
        js_files = [f for f in files if f.language in ("javascript", "typescript")]
        uses_cookie_session = any(
            _EXPRESS_COOKIE_SESSION_RE.search(f.stripped) for f in js_files
        )
        has_csrf_mw = any(_EXPRESS_CSRF_MW_RE.search(f.stripped) for f in js_files)
        if uses_cookie_session and not has_csrf_mw:
            for src in js_files:
                for m in _EXPRESS_STATE_CHANGING_ROUTE_RE.finditer(src.stripped):
                    method = m.group(1).upper()
                    route_path = m.group(2)
                    if _STATELESS_WEBHOOK_ROUTE_RE.search(route_path):
                        continue
                    line_no = _line_for_offset(src.stripped, m.start())
                    col_no = _col_for_offset(src.stripped, m.start())
                    findings.append(
                        _make_finding(
                            rule_id="KLY-CSRF-001",
                            title=f"Express cookie-session route {method} {route_path} lacks CSRF middleware",
                            description=(
                                "Detected an Express application using cookie/session middleware "
                                f"with state-changing route {method} '{route_path}' and no recognized "
                                "CSRF protection middleware."
                            ),
                            severity="high",
                            confidence="likely",
                            rel_path=src.rel_path,
                            line=line_no,
                            column=col_no,
                            evidence=[
                                {
                                    "type": "framework-route",
                                    "summary": f"Express cookie-session route {method} '{route_path}' at line {line_no} has no recognized CSRF middleware.",
                                    "redacted": True,
                                    "value": "<redacted>",
                                }
                            ],
                            remediation=remediation,
                            language=src.language,
                            framework="express",
                            discriminator=f"express-csrf-{method}-{route_path}",
                            extra_metadata={"http_method": method, "route_path": route_path},
                        )
                    )

    return findings


# ---------------------------------------------------------------------------
# Rule 8: KLY-RATE-001 — Sensitive route lacks rate-limit evidence (framework-only)
# ---------------------------------------------------------------------------

_LARAVEL_ROUTE_RE = re.compile(
    r"""Route::(post|put|patch|delete|any|match)\s*\(\s*['"]([^'"]+)['"][^;]*;""",
    re.IGNORECASE,
)
_LARAVEL_GROUP_THROTTLE_RE = re.compile(
    r"""Route::(?:middleware\s*\([^)]*throttle[^)]*\)|group\s*\(\s*\[[^\]]*throttle[^\]]*\])""",
    re.IGNORECASE,
)
_EXPRESS_RATE_ROUTE_RE = re.compile(
    r"""\b(app|router)\.(post|put|patch|delete)\s*\(\s*['"]([^'"]+)['"]\s*,([^;\n{]+)""",
    re.IGNORECASE,
)
_EXPRESS_GLOBAL_LIMITER_RE = re.compile(
    r"""\b(?:app|router)\.use\s*\([^)]*(?:rateLimit|limiter|RateLimiter|slowDown|throttle)""",
    re.IGNORECASE,
)
_EXPRESS_ROUTE_LIMITER_RE = re.compile(
    r"""(?:rateLimit|limiter|RateLimiter|slowDown|throttle)""",
    re.IGNORECASE,
)


def _check_rate_001(
    files: list[_SourceFile],
    frameworks: dict[str, tuple[str, ...]],
) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    if not ("laravel" in frameworks or "express" in frameworks):
        return findings

    remediation = (
        "Attach an application-level rate limiter (such as Laravel throttle middleware "
        "or express-rate-limit) to sensitive endpoints, or verify and document equivalent "
        "enforcement at an upstream reverse proxy or API gateway."
    )

    if "laravel" in frameworks:
        # Check if Kernel.php applies global throttle to api middleware group
        api_global_throttle = any(
            src.rel_path.endswith("Kernel.php")
            and bool(re.search(r"['\"]api['\"]\s*=>\s*\[[^\]]*throttle", src.stripped, re.DOTALL))
            for src in files
            if src.language == "php"
        )
        for src in files:
            if src.language != "php" or src.is_blade:
                continue
            if not (src.rel_path.startswith("routes/") or "/routes/" in src.rel_path or "Route::" in src.stripped):
                continue
            if src.rel_path.endswith("routes/api.php") and api_global_throttle:
                continue

            # Collect line ranges covered by throttle-protected Route groups
            throttled_spans: list[tuple[int, int]] = []
            for gm in _LARAVEL_GROUP_THROTTLE_RE.finditer(src.stripped):
                brace_idx = src.stripped.find("{", gm.end())
                if brace_idx != -1:
                    throttled_spans.append(_extract_brace_block(src.stripped, brace_idx))

            for m in _LARAVEL_ROUTE_RE.finditer(src.stripped):
                method = m.group(1).upper()
                route_path = m.group(2)
                if not _SENSITIVE_ROUTE_RE.search(route_path):
                    continue
                stmt = m.group(0)
                if re.search(r"\bthrottle\b", stmt, re.IGNORECASE):
                    continue
                if any(start <= m.start() <= end for start, end in throttled_spans):
                    continue
                line_no = _line_for_offset(src.stripped, m.start())
                col_no = _col_for_offset(src.stripped, m.start())
                severity = "high" if _HIGH_SENSITIVE_ROUTE_RE.search(route_path) else "medium"
                findings.append(
                    _make_finding(
                        rule_id="KLY-RATE-001",
                        title=f"Laravel sensitive route {method} {route_path} lacks detectable throttle middleware",
                        description=(
                            f"Sensitive Laravel route {method} '{route_path}' does not show "
                            "application-level throttle middleware. An upstream reverse proxy, "
                            "WAF, or API gateway may enforce rate limits outside static visibility."
                        ),
                        severity=severity,
                        confidence="requires_review",
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "framework-route",
                                "summary": f"Sensitive Laravel route {method} '{route_path}' at line {line_no} has no detectable throttle middleware.",
                                "redacted": True,
                                "value": "<redacted>",
                            },
                            {
                                "type": "coverage-limit",
                                "summary": "Static analysis cannot observe upstream reverse-proxy or API-gateway rate limiting.",
                            },
                        ],
                        remediation=remediation,
                        language="php",
                        framework="laravel",
                        discriminator=f"laravel-rate-{method}-{route_path}",
                        extra_metadata={
                            "http_method": method,
                            "route_path": route_path,
                            "external_controls_possible": True,
                        },
                    )
                )

    if "express" in frameworks:
        js_files = [f for f in files if f.language in ("javascript", "typescript")]
        has_global_limiter = any(
            _EXPRESS_GLOBAL_LIMITER_RE.search(f.stripped) for f in js_files
        )
        if not has_global_limiter:
            for src in js_files:
                for m in _EXPRESS_RATE_ROUTE_RE.finditer(src.stripped):
                    method = m.group(2).upper()
                    route_path = m.group(3)
                    rest = m.group(4)
                    if not _SENSITIVE_ROUTE_RE.search(route_path):
                        continue
                    if _EXPRESS_ROUTE_LIMITER_RE.search(rest):
                        continue
                    # Also check app.use('/login', limiter) targeting the same path
                    escaped_route = re.escape(route_path)
                    if re.search(
                        rf"""\b(?:app|router)\.use\s*\(\s*['"]{escaped_route}['"][^)]*(?:rateLimit|limiter|RateLimiter|slowDown|throttle)""",
                        src.stripped,
                        re.IGNORECASE,
                    ):
                        continue
                    line_no = _line_for_offset(src.stripped, m.start())
                    col_no = _col_for_offset(src.stripped, m.start())
                    severity = "high" if _HIGH_SENSITIVE_ROUTE_RE.search(route_path) else "medium"
                    findings.append(
                        _make_finding(
                            rule_id="KLY-RATE-001",
                            title=f"Express sensitive route {method} {route_path} lacks detectable rate-limit middleware",
                            description=(
                                f"Sensitive Express route {method} '{route_path}' does not show "
                                "application-level rate-limit middleware. An upstream reverse proxy, "
                                "WAF, or API gateway may enforce rate limits outside static visibility."
                            ),
                            severity=severity,
                            confidence="requires_review",
                            rel_path=src.rel_path,
                            line=line_no,
                            column=col_no,
                            evidence=[
                                {
                                    "type": "framework-route",
                                    "summary": f"Sensitive Express route {method} '{route_path}' at line {line_no} has no detectable rate-limit middleware.",
                                    "redacted": True,
                                    "value": "<redacted>",
                                },
                                {
                                    "type": "coverage-limit",
                                    "summary": "Static analysis cannot observe upstream reverse-proxy or API-gateway rate limiting.",
                                },
                            ],
                            remediation=remediation,
                            language=src.language,
                            framework="express",
                            discriminator=f"express-rate-{method}-{route_path}",
                            extra_metadata={
                                "http_method": method,
                                "route_path": route_path,
                                "external_controls_possible": True,
                            },
                        )
                    )

    return findings


# ---------------------------------------------------------------------------
# Rule 9: KLY-CODE-001 — Suspicious dynamic-execution / backdoor-like constructs
# ---------------------------------------------------------------------------

_PHP_DANGEROUS_CALL_RE = re.compile(
    r"\b(eval|assert|system|shell_exec|exec|passthru|proc_open|popen)\s*\(",
    re.IGNORECASE,
)
_PHP_OBFUSCATION_RE = re.compile(
    r"\b(?:base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin)\s*\(",
    re.IGNORECASE,
)
_JS_DANGEROUS_CALL_RE = re.compile(
    r"\b(eval|new\s+Function|child_process\.execSync|child_process\.exec|execSync|exec)\s*\(",
)
_JS_OBFUSCATION_RE = re.compile(
    r"""(?:Buffer\.from\s*\([^)]*['"]base64['"]\s*\)|\batob\s*\()"""
)


def _collect_php_obfuscated_vars(text: str) -> set[str]:
    obf: set[str] = set()
    for m in re.finditer(r"(\$[A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;]+);", text):
        if _PHP_OBFUSCATION_RE.search(m.group(2)):
            obf.add(m.group(1))
    return obf


def _collect_js_obfuscated_vars(text: str) -> set[str]:
    obf: set[str] = set()
    for m in re.finditer(r"\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\n]+)", text):
        if _JS_OBFUSCATION_RE.search(m.group(2)):
            obf.add(m.group(1))
    return obf


def _check_code_001(
    files: list[_SourceFile],
    frameworks: dict[str, tuple[str, ...]],
) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    remediation = (
        "Remove dynamic code/shell execution where unnecessary, avoid passing untrusted "
        "or decoded input to execution primitives, and replace with explicit allowlisted APIs."
    )

    for src in files:
        if src.language == "php" and not src.is_blade:
            tainted = _collect_php_tainted_vars(src.stripped)
            obf_vars = _collect_php_obfuscated_vars(src.stripped)
            fw = "laravel" if "laravel" in frameworks else "generic-php"
            for m in _PHP_DANGEROUS_CALL_RE.finditer(src.stripped):
                prim = m.group(1).lower()
                args, _ = _extract_call_args(src.stripped, m.end() - 1)
                signals: list[str] = []
                is_tainted, is_direct_input = _expr_uses_php_taint(args, tainted)
                if is_tainted:
                    signals.append("untrusted_input")
                has_direct_obf = bool(_PHP_OBFUSCATION_RE.search(args))
                has_var_obf = any(re.search(rf"{re.escape(v)}\b", args) for v in obf_vars)
                if has_direct_obf or has_var_obf:
                    signals.append("decoding_obfuscation_chain")
                if not signals:
                    continue
                line_no = _line_for_offset(src.stripped, m.start())
                col_no = _col_for_offset(src.stripped, m.start())
                is_strong = is_direct_input or has_direct_obf
                findings.append(
                    _make_finding(
                        rule_id="KLY-CODE-001",
                        title=f"Suspicious PHP dynamic execution via '{prim}' with strengthening signal",
                        description=(
                            f"Dangerous PHP primitive '{prim}' is combined with "
                            + ", ".join(signals)
                            + ". Manual review is required without assuming developer intent."
                        ),
                        severity="critical" if is_strong else "high",
                        confidence="confirmed" if is_strong else "likely",
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "static-pattern",
                                "summary": f"PHP '{prim}' at line {line_no} combined with {', '.join(signals)}.",
                                "redacted": True,
                                "value": "<redacted>",
                            }
                        ],
                        remediation=remediation,
                        language="php",
                        framework=fw,
                        discriminator=f"php-code-{prim}",
                        extra_metadata={"primitive": prim, "detected_signals": signals},
                    )
                )

        elif src.language in ("javascript", "typescript"):
            tainted = _collect_js_tainted_vars(src.stripped)
            obf_vars = _collect_js_obfuscated_vars(src.stripped)
            has_child_process = bool(re.search(r"""['"](?:node:)?child_process['"]""", src.stripped))
            fw = "express" if "express" in frameworks else "generic-node"
            for m in _JS_DANGEROUS_CALL_RE.finditer(src.stripped):
                prim = re.sub(r"\s+", " ", m.group(1))
                if prim in ("exec", "execSync") and not has_child_process:
                    # Avoid matching RegExp.prototype.exec() when child_process is not imported.
                    continue
                # Avoid matching obj.exec(...) unless it is child_process.exec
                if prim in ("exec", "execSync") and m.start() > 0 and src.stripped[m.start() - 1] == ".":
                    continue
                args, _ = _extract_call_args(src.stripped, m.end() - 1)
                signals = []
                is_tainted, is_direct_input = _expr_uses_js_taint(args, tainted)
                if is_tainted:
                    signals.append("untrusted_input")
                has_direct_obf = bool(_JS_OBFUSCATION_RE.search(args))
                has_var_obf = any(re.search(rf"\b{re.escape(v)}\b", args) for v in obf_vars)
                if has_direct_obf or has_var_obf:
                    signals.append("decoding_obfuscation_chain")
                if not signals:
                    continue
                line_no = _line_for_offset(src.stripped, m.start())
                col_no = _col_for_offset(src.stripped, m.start())
                is_strong = is_direct_input or has_direct_obf
                findings.append(
                    _make_finding(
                        rule_id="KLY-CODE-001",
                        title=f"Suspicious Node dynamic execution via '{prim}' with strengthening signal",
                        description=(
                            f"Dangerous Node primitive '{prim}' is combined with "
                            + ", ".join(signals)
                            + ". Manual review is required without assuming developer intent."
                        ),
                        severity="critical" if is_strong else "high",
                        confidence="confirmed" if is_strong else "likely",
                        rel_path=src.rel_path,
                        line=line_no,
                        column=col_no,
                        evidence=[
                            {
                                "type": "static-pattern",
                                "summary": f"Node '{prim}' at line {line_no} combined with {', '.join(signals)}.",
                                "redacted": True,
                                "value": "<redacted>",
                            }
                        ],
                        remediation=remediation,
                        language=src.language,
                        framework=fw,
                        discriminator=f"js-code-{prim}",
                        extra_metadata={"primitive": prim, "detected_signals": signals},
                    )
                )

    return findings


_RULE_EVALUATORS = {
    "KLY-SESSION-001": _check_session_001,
    "KLY-SESSION-002": _check_session_002,
    "KLY-FILE-001": _check_file_001,
    "KLY-FILE-002": _check_file_002,
    "KLY-SQL-001": _check_sql_001,
    "KLY-XSS-001": _check_xss_001,
    "KLY-CSRF-001": _check_csrf_001,
    "KLY-RATE-001": _check_rate_001,
    "KLY-CODE-001": _check_code_001,
}


def scan_language_rules(
    context: ScanContext,
    enabled_rules: Iterable[str] | None = None,
) -> list[dict[str, object]]:
    """Run selected language- and framework-aware CodeGuard rules on context.root."""
    selected = _resolve_enabled_rules(enabled_rules)
    if not selected:
        return []

    frameworks = detect_frameworks(context.root)
    files = _iter_project_files(context.root, context.staged_paths)
    if not files:
        return []

    findings: list[dict[str, object]] = []
    seen_ids: set[str] = set()
    for rule_id in selected:
        evaluator = _RULE_EVALUATORS[rule_id]
        for finding in evaluator(files, frameworks):
            fid = str(finding["finding_id"])
            if fid not in seen_ids:
                seen_ids.add(fid)
                findings.append(finding)

    return sorted(
        findings,
        key=lambda item: (
            str(item["rule_id"]),
            str((item.get("location") or {}).get("path", "")),
            int((item.get("location") or {}).get("line", 0)),
            str(item["finding_id"]),
        ),
    )


def scanner(enabled_rules: Iterable[str] | None = None) -> Scanner:
    """Return a CodeGuard Scanner for experimental language-aware security rules."""
    selected = _resolve_enabled_rules(enabled_rules)
    return Scanner(
        "language-rules",
        lambda context: scan_language_rules(context, enabled_rules=selected),
    )


__all__ = [
    "MAX_FILE_BYTES",
    "MAX_FILES_SCANNED",
    "RULE_CATALOG",
    "RuleMetadata",
    "SKIP_DIRS",
    "detect_frameworks",
    "scan_language_rules",
    "scanner",
    "unsupported_framework_rules",
]
