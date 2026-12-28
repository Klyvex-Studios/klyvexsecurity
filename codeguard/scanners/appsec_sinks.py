# SPDX-License-Identifier: MPL-2.0
"""High-signal, zero-dependency AppSec sink and transport/crypto hygiene scanner.

Distilled from the Klyvex v2.0 AppSec modules and OWASP ASVS 5.0 controls:
- KLY-TLS-001: TLS certificate verification disabled
- KLY-CORS-001: Wildcard CORS origin combined with credentials
- KLY-DESER-001: Unsafe deserialization of untrusted or unguarded inputs
- KLY-CRYPTO-001: Non-CSPRNG token generation or unsalted MD5/SHA1 password hashing
- KLY-ORM-001: Raw ORM SQL query methods with variable interpolation/concatenation
- KLY-CSP-001: Weak or permissive Content-Security-Policy header ('unsafe-inline', 'unsafe-eval', or wildcard script/default source)
- KLY-HDR-001: Missing or weak HTTP security headers (HSTS, clickjacking, nosniff) in deployment header configuration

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
HEADER_CONFIG_NAMES = frozenset({
    "vercel.json",
    "firebase.json",
    "staticwebapp.config.json",
    "netlify.toml",
    "_headers",
    ".htaccess",
})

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

_CSP_HEADER_LINE_RE = re.compile(
    r"""(?i)(?:(?:setHeader|header|add_header|Header\s+(?:always\s+)?set)\s*\(?\s*['"]?Content-Security-Policy(?!-Report-Only)['"]?"""
    r"""|['"]?Content-Security-Policy(?!-Report-Only)['"]?\s*[:=]\s*)"""
)
_CSP_KEY_PAIR_RE = re.compile(
    r"""(?i)(?:key|name)\s*:\s*['"]Content-Security-Policy(?!-Report-Only)['"]"""
)
_CSP_WEAK_TOKENS_RE = re.compile(
    r"""(?i)(?:'unsafe-inline'|'unsafe-eval'|(?:script-src|default-src)\s+[^;"'\n]*?(?:^|\s)\*(?:\s|;|["']|$))"""
)
_HSTS_MAX_AGE_RE = re.compile(r"""(?i)max-age\s*=\s*(\d+)""")
_HEADER_LINE_KV_RE = re.compile(
    r"""^\s*(?:Header\s+(?:always\s+)?set\s+|add_header\s+)?['"]?([A-Za-z][A-Za-z0-9-]*)['"]?\s*(?:[:=]|\s+)\s*['"]?([^'"\r\n;]+(?:;[^'"\r\n]*)?)['"]?\s*;?\s*$"""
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
    "KLY-CSP-001": _RuleSpec(
        rule_id="KLY-CSP-001",
        title="Permissive Content-Security-Policy allows unsafe-inline, unsafe-eval, or wildcard sources",
        category="transport-and-headers",
        severity="medium",
        confidence="confirmed",
        remediation=(
            "Remove 'unsafe-inline', 'unsafe-eval', and wildcard '*' sources from Content-Security-Policy; "
            "use strict 'self' allowlists, nonces/hashes, object-src 'none', and frame-ancestors 'none'."
        ),
    ),
    "KLY-HDR-001": _RuleSpec(
        rule_id="KLY-HDR-001",
        title="Missing or weak HTTP security headers in deployment configuration",
        category="transport-and-headers",
        severity="low",
        confidence="likely",
        remediation=(
            "Configure Strict-Transport-Security (max-age=63072000; includeSubDomains; preload), "
            "X-Content-Type-Options: nosniff, and clickjacking protection (X-Frame-Options: DENY and/or CSP frame-ancestors)."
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
    if name_lower in HEADER_CONFIG_NAMES or (
        path.suffix.lower() == ".conf" and any(tok in name_lower for tok in ("nginx", "apache", "httpd", "security"))
    ):
        return "hdr_cfg"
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
    if kind == "hdr_cfg":
        return text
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


def _find_line_number(lines: list[str], needle: str, default: int = 1) -> int:
    needle_lower = needle.lower()
    for idx, raw in enumerate(lines, start=1):
        if needle_lower in raw.lower():
            return idx
    return default


def _extract_json_headers(obj: object) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        global_headers = obj.get("globalHeaders")
        if isinstance(global_headers, dict):
            for k, v in global_headers.items():
                if isinstance(k, str) and isinstance(v, str):
                    found.append((k, v))
        headers_val = obj.get("headers")
        if isinstance(headers_val, list):
            for entry in headers_val:
                if isinstance(entry, dict):
                    if isinstance(entry.get("key"), str) and isinstance(entry.get("value"), str):
                        found.append((entry["key"], entry["value"]))
                    sub = entry.get("headers")
                    if isinstance(sub, list):
                        for item in sub:
                            if isinstance(item, dict) and isinstance(item.get("key"), str) and isinstance(item.get("value"), str):
                                found.append((item["key"], item["value"]))
        for k, v in obj.items():
            if k not in ("headers", "globalHeaders") and isinstance(v, (dict, list)):
                found.extend(_extract_json_headers(v))
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                found.extend(_extract_json_headers(item))
    return found


def _scan_header_config(rel_path: str, text: str) -> list[dict[str, object]]:
    lines = text.splitlines()
    findings: list[dict[str, object]] = []
    seen_line_rules: set[tuple[str, int]] = set()

    def _emit(rule_id: str, line_no: int, summary: str) -> None:
        key = (rule_id, line_no)
        if key not in seen_line_rules:
            seen_line_rules.add(key)
            findings.append(_make_finding(rule_id, rel_path, line_no, summary))

    entries: list[tuple[str, str, int]] = []
    is_json = rel_path.lower().endswith(".json")
    if is_json:
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = None
        if parsed is not None:
            for key, value in _extract_json_headers(parsed):
                line_no = _find_line_number(lines, value, _find_line_number(lines, key, 1))
                entries.append((key, value, line_no))
    else:
        for idx, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = _HEADER_LINE_KV_RE.match(raw)
            if m:
                key, value = m.group(1), m.group(2).strip()
                if "-" in key or key.lower() in {"content-security-policy", "x-frame-options", "x-content-type-options", "strict-transport-security", "referrer-policy", "permissions-policy"}:
                    entries.append((key, value, idx))

    if not entries:
        return findings

    header_values: dict[str, list[tuple[str, int]]] = {}
    for key, value, line_no in entries:
        header_values.setdefault(key.lower(), []).append((value, line_no))

    for csp_val, line_no in header_values.get("content-security-policy", ()):
        if _CSP_WEAK_TOKENS_RE.search(csp_val):
            _emit(
                "KLY-CSP-001",
                line_no,
                "Content-Security-Policy header permits 'unsafe-inline', 'unsafe-eval', or wildcard script/default source",
            )

    missing_issues: list[str] = []
    hsts_entries = header_values.get("strict-transport-security", [])
    if not hsts_entries:
        missing_issues.append("Strict-Transport-Security")
    else:
        has_strong_hsts = False
        for hsts_val, _ in hsts_entries:
            age_m = _HSTS_MAX_AGE_RE.search(hsts_val)
            age = int(age_m.group(1)) if age_m else 0
            if age >= 31536000 and "includesubdomains" in hsts_val.lower():
                has_strong_hsts = True
                break
        if not has_strong_hsts:
            missing_issues.append("Strict-Transport-Security (max-age>=31536000 with includeSubDomains)")

    has_xfo = bool(header_values.get("x-frame-options"))
    has_frame_ancestors = any(
        "frame-ancestors" in val.lower() for val, _ in header_values.get("content-security-policy", ())
    )
    if not has_xfo and not has_frame_ancestors:
        missing_issues.append("X-Frame-Options or CSP frame-ancestors")

    has_nosniff = any(
        "nosniff" in val.lower() for val, _ in header_values.get("x-content-type-options", ())
    )
    if not has_nosniff:
        missing_issues.append("X-Content-Type-Options: nosniff")

    if missing_issues:
        anchor_line = _find_line_number(lines, "headers", entries[0][2])
        _emit(
            "KLY-HDR-001",
            anchor_line,
            f"Deployment header configuration is missing or weak for: {', '.join(missing_issues)}",
        )

    return findings


def _scan_file(rel_path: str, text: str, kind: str, *, is_blade: bool) -> list[dict[str, object]]:
    if kind == "hdr_cfg":
        return _scan_header_config(rel_path, text)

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

        if kind in ("php", "js", "py"):
            if _CSP_HEADER_LINE_RE.search(line) and _CSP_WEAK_TOKENS_RE.search(line):
                if not (kind == "js" and _standalone_string(line)):
                    _emit(
                        "KLY-CSP-001",
                        idx,
                        "Content-Security-Policy header permits 'unsafe-inline', 'unsafe-eval', or wildcard script/default source",
                    )
            elif _CSP_KEY_PAIR_RE.search(line):
                window = "\n".join(lines[idx - 1 : min(len(lines), idx + 3)])
                if _CSP_WEAK_TOKENS_RE.search(window):
                    _emit(
                        "KLY-CSP-001",
                        idx,
                        "Content-Security-Policy header permits 'unsafe-inline', 'unsafe-eval', or wildcard script/default source",
                    )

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
