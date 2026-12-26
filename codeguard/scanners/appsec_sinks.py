# SPDX-License-Identifier: MPL-2.0
"""High-signal, zero-dependency AppSec sink and transport/crypto hygiene scanner.

Distilled from the Klyvex v2.0 AppSec modules and OWASP ASVS 5.0 controls:
- KLY-TLS-001: TLS certificate verification disabled
- KLY-CORS-001: Wildcard CORS origin combined with credentials
- KLY-DESER-001: Unsafe deserialization of untrusted or unguarded inputs
- KLY-CRYPTO-001: Non-CSPRNG token generation or unsalted MD5/SHA1 password hashing
- KLY-ORM-001: Raw ORM SQL query methods with variable interpolation/concatenation

Bounded to 256 KiB per file and 5,000 files; skips symlinks, vendor/dependency
directories, and synthetic test/fixture directories; never emits raw secrets.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Mapping

from codeguard.core import SCHEMA_VERSION, ScanContext, Scanner, validate_finding
from codeguard.scanners.language_rules import (
    MAX_FILE_BYTES,
    MAX_FILES_SCANNED,
    PHP_EXTENSIONS,
    JS_EXTENSIONS,
    TS_EXTENSIONS,
    SKIP_DIRS,
    _sanitize_text,
    _strip_comments_preserve_lines,
)

CREATED_AT = "2026-12-17T00:00:00Z"
RULE_VERSION = "0.1.0"
APPSEC_SKIP_DIRS = SKIP_DIRS | frozenset({".semgrep", "fixtures", "testdata", "dist", "build", "coverage"})
PY_EXTENSIONS = frozenset({".py"})
CFG_EXTENSIONS = frozenset({".env"})

_TEST_FILE_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|fixtures)/(?:.*)|"
    r"(?:^|/)(?:test_[^/]+\.py|[^/]+\.(?:test|spec)\.[cm]?[jt]sx?|[^/]+Test\.php)$",
    re.IGNORECASE,
)
_PY_COMMENT_RE = re.compile(r"#[^\n]*")

_TLS_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"""NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0['"]?"""), "Node TLS certificate validation disabled via environment override"),
    (re.compile(r"""rejectUnauthorized\s*:\s*false\b"""), "TLS rejectUnauthorized flag disabled"),
    (re.compile(r"""CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b""", re.I), "cURL SSL peer verification disabled"),
    (re.compile(r"""['"]verify['"]\s*=>\s*false\b"""), "HTTP client TLS verification disabled"),
    (re.compile(r"""\b(?:requests|httpx)\.[a-z_]+\([^)\n]*\bverify\s*=\s*False\b"""), "Python HTTP client TLS verification disabled"),
)
_LOCALHOST_RE = re.compile(r"(?i)\b(?:localhost|127\.0\.0\.1|::1)\b")

_CORS_WILDCARD_RE = re.compile(
    r"""(?i)(?:Access-Control-Allow-Origin['":\s=]+\*|"""
    r"""\borigin\s*:\s*['"]\*['"]|['"]allowed_origins['"]\s*=>\s*\[\s*['"]\*['"]\s*\])"""
)
_CORS_CREDS_RE = re.compile(
    r"""(?i)(?:Access-Control-Allow-Credentials['":\s=]+true|"""
    r"""\bcredentials\s*:\s*true\b|['"]supports_credentials['"]\s*=>\s*true\b)"""
)

_PHP_UNSERIALIZE_RE = re.compile(
    r"""\bunserialize\s*\(\s*(?:base64_decode\s*\(\s*)?(?:\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|\$request->|file_get_contents\s*\(\s*['"]php://input['"])"""
)
_PY_PICKLE_RE = re.compile(r"""\bpickle\.loads?\s*\(""")
_PY_YAML_LOAD_RE = re.compile(r"""\byaml\.load\s*\((?![^)\n]*\bLoader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader)\b)""")

_WEAK_PRNG_ASSIGN_RE = re.compile(
    r"""(?i)\b(?:[a-z_]*?(?:token|secret|otp|pin|csrf|reset_?code|api_?key|nonce|salt|session_?id|auth_?code)[a-z0-9_]*)\b"""
    r"""\s*=\s*[^;\n]{0,80}\b(?:Math\.random|mt_rand|rand|uniqid)\s*\("""
)
_WEAK_PASS_HASH_RE = re.compile(
    r"""(?i)\b(?:md5|sha1)\s*\(\s*(?:\$_(?:POST|GET|REQUEST)\s*\[[^\]]*(?:pass|pwd)[^\]]*\]|\$(?:password|passwd|pwd)\b)"""
)

_RAW_ORM_INTERP_RE = re.compile(
    r"""(?:DB::raw|->whereRaw|->selectRaw|->orderByRaw|\$wpdb->query|sequelize\.query|prisma\.\$queryRawUnsafe)\s*\(\s*"""
    r"""(?:["'][^"'\n]*(?:\$[A-Za-z_]|(?<!\\)\$\{)|`[^`\n]*\$\{|["'][^"'\n]*["']\s*(?:\.|\+)\s*(?:\$|req\.|request\.))"""
)


@dataclass(frozen=True)
class _RuleSpec:
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    remediation: str


_SPECS: dict[str, _RuleSpec] = {
    "KLY-TLS-001": _RuleSpec(
        rule_id="KLY-TLS-001",
        title="TLS certificate verification explicitly disabled",
        category="transport-security",
        severity="high",
        confidence="confirmed",
        remediation=(
            "Remove TLS certificate-verification bypass flags and configure a valid CA bundle in staging/production."
        ),
    ),
    "KLY-CORS-001": _RuleSpec(
        rule_id="KLY-CORS-001",
        title="Wildcard CORS origin configured alongside credentials",
        category="cors-security",
        severity="high",
        confidence="likely",
        remediation=(
            "Replace wildcard '*' CORS origins with an explicit allowlist of trusted HTTPS origins "
            "when credentials (cookies or Authorization headers) are enabled."
        ),
    ),
    "KLY-DESER-001": _RuleSpec(
        rule_id="KLY-DESER-001",
        title="Unsafe deserialization on untrusted or unguarded data",
        category="deserialization",
        severity="critical",
        confidence="confirmed",
        remediation=(
            "Replace PHP unserialize() and Python pickle/unguarded YAML loaders with strict JSON parsing "
            "(json_decode(..., JSON_THROW_ON_ERROR)) or yaml.safe_load(), and validate schemas."
        ),
    ),
    "KLY-CRYPTO-001": _RuleSpec(
        rule_id="KLY-CRYPTO-001",
        title="Weak PRNG or broken password hash used in security-sensitive context",
        category="cryptography",
        severity="medium",
        confidence="likely",
        remediation=(
            "Use CSPRNG APIs (random_bytes(), crypto.randomBytes(), secrets.token_urlsafe()) for tokens/OTPs, "
            "and password_hash() / Argon2id / bcrypt for password storage."
        ),
    ),
    "KLY-ORM-001": _RuleSpec(
        rule_id="KLY-ORM-001",
        title="Raw ORM/SQL method receives interpolated or concatenated input",
        category="sql-injection",
        severity="high",
        confidence="likely",
        remediation=(
            "Pass bound parameter arrays (? or :name placeholders) to raw query methods or use typed "
            "ORM query builders with strict allowlists for dynamic column/sort names."
        ),
    ),
}


def _deterministic_id(rule_id: str, rel_path: str, line_no: int) -> str:
    digest = hashlib.sha256(f"{rule_id}|{rel_path}|{line_no}".encode("utf-8")).hexdigest()[:16]
    return f"{rule_id.lower()}-{digest}"


def _make_finding(rule_id: str, rel_path: str, line_no: int, summary: str) -> dict[str, object]:
    spec = _SPECS[rule_id]
    return {
        "schema_version": SCHEMA_VERSION,
        "finding_id": _deterministic_id(rule_id, rel_path, line_no),
        "rule_id": rule_id,
        "rule_version": RULE_VERSION,
        "title": spec.title,
        "description": _sanitize_text(f"{spec.title} observed in {rel_path}:{line_no}."),
        "severity": spec.severity,
        "confidence": spec.confidence,
        "scope": "codeguard",
        "category": spec.category,
        "location": {"path": rel_path, "line": line_no},
        "evidence": [{
            "type": "static-sink",
            "summary": _sanitize_text(summary),
            "value": "<redacted>",
            "redacted": True,
        }],
        "remediation": spec.remediation,
        "metadata": {"source": "appsec-sinks"},
        "created_at": CREATED_AT,
    }


def _classify_extension(path: Path) -> str | None:
    name_lower = path.name.lower()
    if name_lower == ".env" or name_lower.startswith(".env."):
        if any(tok in name_lower for tok in (".example", ".sample", ".template")):
            return None
        return "cfg"
    suffix = path.suffix.lower()
    if suffix in PHP_EXTENSIONS:
        return "php"
    if suffix in JS_EXTENSIONS or suffix in TS_EXTENSIONS:
        return "js"
    if suffix in PY_EXTENSIONS:
        return "py"
    if suffix in CFG_EXTENSIONS:
        return "cfg"
    return None


def _read_text_bounded(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > MAX_FILE_BYTES:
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


def _strip_for_kind(text: str, kind: str, *, is_blade: bool) -> str:
    if kind in ("php", "js"):
        return _strip_comments_preserve_lines(text, "php" if kind == "php" else "javascript", is_blade=is_blade)
    return _PY_COMMENT_RE.sub(lambda m: " " * len(m.group(0)), text)


def _iter_target_files(root: Path, staged_paths: tuple[str, ...] = ()) -> list[tuple[str, Path, str]]:
    try:
        resolved_root = root.resolve(strict=True)
    except OSError:
        return []
    if not resolved_root.is_dir():
        return []

    collected: list[tuple[str, Path, str]] = []
    if staged_paths:
        for rel in sorted(set(staged_paths)):
            rel_obj = Path(rel)
            if rel_obj.is_absolute() or ".." in rel_obj.parts:
                continue
            if any(part in APPSEC_SKIP_DIRS for part in rel_obj.parts[:-1]):
                continue
            if _TEST_FILE_RE.search(rel):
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
            kind = _classify_extension(resolved_file)
            if kind is not None:
                collected.append((rel_obj.as_posix(), resolved_file, kind))
            if len(collected) >= MAX_FILES_SCANNED:
                break
        return collected

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in APPSEC_SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            if full.is_symlink():
                continue
            kind = _classify_extension(full)
            if kind is None:
                continue
            rel = full.relative_to(resolved_root).as_posix()
            if _TEST_FILE_RE.search(rel):
                continue
            collected.append((rel, full, kind))
            if len(collected) >= MAX_FILES_SCANNED:
                return collected
    return collected


def _standalone_string(line: str) -> bool:
    """A complete JSON string in a JS/TS list is data, including quoted examples."""
    value = line.strip().removesuffix(",").rstrip()
    if not value.startswith('"') or not value.endswith('"'):
        return False
    try:
        return isinstance(json.loads(value), str)
    except ValueError:
        return False


def _scan_file(rel_path: str, text: str, kind: str, *, is_blade: bool) -> list[dict[str, object]]:
    cleaned = _strip_for_kind(text, kind, is_blade=is_blade)
    lines = cleaned.splitlines()
    findings: list[dict[str, object]] = []
    seen_line_rules: set[tuple[str, int]] = set()

    def _emit(rule_id: str, line_no: int, summary: str) -> None:
        key = (rule_id, line_no)
        if key not in seen_line_rules:
            seen_line_rules.add(key)
            findings.append(_make_finding(rule_id, rel_path, line_no, summary))

    cors_origin_line: int | None = None
    cors_creds_present = False

    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue

        for pat, desc in _TLS_PATTERNS:
            if pat.search(line) and not _LOCALHOST_RE.search(line):
                if kind == "js" and _standalone_string(line):
                    break
                _emit("KLY-TLS-001", idx, desc)
                break

        if cors_origin_line is None and _CORS_WILDCARD_RE.search(line):
            cors_origin_line = idx
        if _CORS_CREDS_RE.search(line):
            cors_creds_present = True

        if kind == "php":
            if _PHP_UNSERIALIZE_RE.search(line) and "allowed_classes" not in line:
                _emit("KLY-DESER-001", idx, "PHP unserialize() invoked on request or decoded input")
            if _WEAK_PASS_HASH_RE.search(line):
                _emit("KLY-CRYPTO-001", idx, "Unsalted MD5/SHA1 applied to password input")
        elif kind == "py":
            if _PY_PICKLE_RE.search(line) or _PY_YAML_LOAD_RE.search(line):
                _emit("KLY-DESER-001", idx, "Unsafe Python pickle or unguarded YAML deserialization call")

        if kind in ("php", "js"):
            if _WEAK_PRNG_ASSIGN_RE.search(line):
                _emit("KLY-CRYPTO-001", idx, "Non-cryptographic PRNG used for security-sensitive value")
            if _RAW_ORM_INTERP_RE.search(line):
                _emit("KLY-ORM-001", idx, "Raw ORM/SQL helper invoked with interpolated or concatenated input")

    if cors_origin_line is not None and cors_creds_present:
        _emit("KLY-CORS-001", cors_origin_line, "Wildcard CORS origin combined with credentialed requests")

    return findings


def run_appsec_sinks(context: ScanContext, *, staged_only: bool = False) -> list[dict[str, object]]:
    """Run bounded high-signal AppSec sink checks for a ScanContext."""
    if staged_only and not context.staged_paths:
        return []
    targets = _iter_target_files(
        context.root,
        staged_paths=context.staged_paths if staged_only else (),
    )
    all_findings: list[dict[str, object]] = []
    for rel_path, full_path, kind in targets:
        text = _read_text_bounded(full_path)
        if text is None:
            continue
        is_blade = rel_path.lower().endswith(".blade.php")
        for item in _scan_file(rel_path, text, kind, is_blade=is_blade):
            all_findings.append(validate_finding(item))
    return all_findings


def scanner(*, staged_only: bool = False) -> Scanner:
    """Create a CodeGuard Scanner compatible with ScannerRegistry."""
    return Scanner(
        "appsec-sinks",
        lambda context: run_appsec_sinks(context, staged_only=staged_only),
    )
