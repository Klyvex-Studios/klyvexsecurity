"""Experimental local Git-index assignment indicator, disabled by default."""
from __future__ import annotations

import hashlib
import io
import re
import tokenize
from bisect import bisect_right

from codeguard.core import CodeGuardError, SCHEMA_VERSION, ScanContext, Scanner
from codeguard.scanners.blob_reader import read_index_blob
from codeguard.scanners.index_blobs import regular_index_blobs

MAX_CANDIDATE_BLOBS = 256
MAX_TOTAL_BYTES = 4 * 1024 * 1024
MAX_FINDINGS = 256
_TEXT_SUFFIXES = (b".py", b".js", b".ts", b".jsx", b".tsx", b".php", b".json", b".yaml", b".yml", b".toml", b".ini", b".conf", b".properties")
# JSX/TSX share the narrow literal syntax and suppression boundaries of JS/TS.
# Type annotations remain TS/TSX-only.
_JS_SOURCE_SUFFIXES = (b".js", b".ts", b".jsx", b".tsx")
_TS_SOURCE_SUFFIXES = (b".ts", b".tsx")

_ASSIGNMENT = re.compile(
    rb"(?im)^[ \t]*(?P<keyquote>['\"]?)(?P<key>api[_-]?key|secret[_-]?key|"
    rb"access[_-]?token|auth[_-]?token|password)(?P=keyquote)[ \t]*[:=][ \t]*"
    rb"(?P<quote>['\"])(?P<value>[^'\"\\\r\n]{12,128})(?P=quote)[ \t]*[,;]?[ \t]*\r?$"
)
_DOTENV_UNQUOTED = re.compile(
    rb"(?im)^[ \t]*(?:export[ \t]+)?(?P<key>api_key|secret_key|access_token|auth_token|password)"
    rb"[ \t]*=[ \t]*(?P<value>[A-Za-z0-9._~+/\-=]{12,128})[ \t]*(?:\#[^\r\n]*)?\r?$"
)
_DOTENV_EXPORTED_QUOTED = re.compile(
    rb"(?im)^[ \t]*export[ \t]+(?P<keyquote>['\"]?)(?P<key>api[_-]?key|secret[_-]?key|"
    rb"access[_-]?token|auth[_-]?token|password)(?P=keyquote)[ \t]*[:=][ \t]*"
    rb"(?P<quote>['\"])(?P<value>[^'\"\\\r\n]{12,128})(?P=quote)[ \t]*[,;]?[ \t]*\r?$"
)
# Dotenv inline comments after quoted values (experimental, default-off).
_DOTENV_QUOTED_COMMENT = re.compile(
    rb"(?im)^[ \t]*(?:export[ \t]+)?(?P<key>api[_-]?key|secret[_-]?key|"
    rb"access[_-]?token|auth[_-]?token|password)[ \t]*=[ \t]*"
    rb"(?P<quote>['\"])(?P<value>[^'\"\\\r\n]{12,128})(?P=quote)"
    rb"[ \t]*\#[^\r\n]*\r?$"
)

# Narrow, experimental JS/TS variable declarations only. No expression evaluation,
# interpolation, cross-line parsing or inference of actual credential validity.
_JS_DECLARATION = re.compile(
    rb"(?im)^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+"
    rb"(?P<key>api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password)"
    rb"[ \t]*=[ \t]*(?P<quote>['\"])(?P<value>[^'\"\\\r\n]{12,128})(?P=quote)"
    rb";?[ \t]*(?://[^\r\n]*)?\r?$"
)

# A separate TypeScript-only, literal-only form. JS files must not accept TS
# annotations, and other types/expressions remain outside this heuristic.
_TS_TYPED_DECLARATION = re.compile(
    rb"(?im)^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+"
    rb"(?P<key>api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password)"
    rb"[ \t]*:[ \t]*string[ \t]*=[ \t]*(?P<quote>['\"])(?P<value>[^'\"\\\r\n]{12,128})(?P=quote)"
    rb";?[ \t]*(?://[^\r\n]*)?\r?$"
)


# Experimental Python-only untyped quoted assignments with a trailing # comment.
# This is intentionally restricted to .py; dotenv quoted-comment handling has
# its own pattern, and JS/TS trailing // syntax is handled separately.
_PY_COMMENTED_ASSIGNMENT = re.compile(
    rb"(?im)^[ \\t]*(?P<key>api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password)"
    rb"[ \\t]*=[ \\t]*(?P<quote>['\\\"])(?P<value>[^'\\\"\\\\\\r\\n]{12,128})(?P=quote)"
    rb"[ \\t]*\\#[^\\r\\n]*\\r?$"
)


# Experimental Python-only annotated literal assignments. This is not a
# Python parser: expressions, interpolations and multiline values are excluded.
_PY_TYPED_DECLARATION = re.compile(
    rb"(?im)^[ \t]*(?P<key>api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|password)"
    rb"[ \t]*:[ \t]*(?-i:str)[ \t]*=[ \t]*(?P<quote>['\"])(?P<value>[^'\"\\\r\n]{12,128})(?P=quote)"
    rb"[ \t]*(?:\#[^\r\n]*)?\r?$"
)


# Exclude standalone JS/TS block comments from the heuristic, without pretending
# to parse general JavaScript expressions or template literals. Preserve byte
# offsets and newline positions so reported line numbers remain deterministic.
_JS_STANDALONE_BLOCK_COMMENT = re.compile(rb"(?m)^[ \t]*/\*[\s\S]*?(?:\*/|\Z)")


def _mask_js_standalone_block_comments(content: bytes) -> bytes:
    return _JS_STANDALONE_BLOCK_COMMENT.sub(
        lambda match: bytes(byte if byte in (10, 13) else 32 for byte in match.group()),
        content,
    )


# Suppress only static multiline JS/TS template bodies in simple variable
# declarations. This is intentionally not a general JavaScript lexer.
_JS_STATIC_MULTILINE_TEMPLATE = re.compile(
    rb"(?m)^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+"
    rb"[A-Za-z_$][A-Za-z0-9_$]*[ \t]*=[ \t]*`"
    rb"(?P<body>(?:[^`\\]|\\[\s\S])*?)`"
)


_JS_TEMPLATE_INTERPOLATION = re.compile(rb"(\\*)\$\{")


def _mask_js_static_multiline_templates(content: bytes) -> bytes:
    """Mask static template bodies while preserving byte offsets and newlines.

    Interpolated and unterminated templates are left unchanged rather than
    suppressing possible executable expressions without a full JS parser.
    """
    def replace(match: re.Match[bytes]) -> bytes:
        body = match.group("body")
        # Odd backslash runs escape the dollar; even runs permit interpolation.
        has_active_interpolation = any(
            len(marker.group(1)) % 2 == 0
            for marker in _JS_TEMPLATE_INTERPOLATION.finditer(body)
        )
        if has_active_interpolation or b"\n" not in body:
            return match.group()
        start, end = match.span("body")
        left, right = start - match.start(), end - match.start()
        return (match.group()[:left]
                + bytes(byte if byte in (10, 13) else 32 for byte in body)
                + match.group()[right:])

    return _JS_STATIC_MULTILINE_TEMPLATE.sub(replace, content)


def _python_multiline_string_ranges(content: bytes) -> tuple[tuple[int, int], ...]:
    """Identify interior lines of Python multiline string tokens.

    Only complete, successfully tokenized files are trusted for suppression.
    On malformed/unsupported source, preserve the original heuristic rather
    than silently treating potential assignments as clean.
    """
    try:
        spans: list[tuple[int, int]] = []
        for token in tokenize.tokenize(io.BytesIO(content).readline):
            if token.type == tokenize.STRING and token.end[0] > token.start[0]:
                spans.append((token.start[0] + 1, token.end[0]))
        return tuple(spans)
    except (tokenize.TokenError, SyntaxError, UnicodeError, LookupError):
        return ()


_DOTENV_TEMPLATES = (b".env.example", b".env.sample", b".env.template", b".env.dist")

_PLACEHOLDERS = (b"your_", b"example_", b"sample_", b"dummy_", b"test_", b"placeholder_", b"replace_", b"changeme", b"<", b"${", b"{{")


def _dotenv_template(name: bytes) -> bool:
    """Exclude template names at any dot-delimited dotenv suffix component."""
    if not name.startswith(b".env."):
        return False
    return any(part in (b"example", b"sample", b"template", b"dist")
               for part in name[5:].split(b"."))


def _candidate(path: bytes) -> bool:
    name = path.rsplit(b"/", 1)[-1].lower()
    # Template dotenv files must not reach the generic quoted matcher either.
    if _dotenv_template(name):
        return False
    return name == b".env" or name.startswith(b".env.") or name.endswith(_TEXT_SUFFIXES)


def _live_dotenv(path: bytes) -> bool:
    name = path.rsplit(b"/", 1)[-1].lower()
    return (name == b".env" or name.startswith(b".env.")) and not _dotenv_template(name)


def _placeholder(value: bytes) -> bool:
    stripped = value.strip().lower()
    return stripped in (b"none", b"null", b"undefined", b"not-set", b"not_configured") or stripped.startswith(_PLACEHOLDERS)


def run_secret_assignment_checks(context: ScanContext, *, staged_only: bool = False):
    """Read only bounded Git-index objects; never emit paths or values."""
    if context.git_root is None:
        return []
    candidates = [entry for entry in regular_index_blobs(context, staged_only=staged_only) if _candidate(entry.path)]
    if len(candidates) > MAX_CANDIDATE_BLOBS:
        raise CodeGuardError("Credential assignment candidate count exceeds the supported limit.")
    findings = []
    total_bytes = 0
    for entry in candidates:
        result = read_index_blob(context, entry)
        if result.status != "read" or result.content is None:
            raise CodeGuardError("Credential assignment input exceeds the supported blob size.")
        content = result.content
        total_bytes += len(content)
        if total_bytes > MAX_TOTAL_BYTES:
            raise CodeGuardError("Credential assignment input exceeds the supported total size.")
        if b"\x00" in content:
            continue
        path_hash = hashlib.sha256(entry.path).hexdigest()
        patterns = (_ASSIGNMENT, _DOTENV_UNQUOTED, _DOTENV_EXPORTED_QUOTED, _DOTENV_QUOTED_COMMENT) if _live_dotenv(entry.path) else (_ASSIGNMENT,)
        # Keep the new heuristic confined to JS/TS/JSX/TSX source files.
        # The existing assignment patterns and dotenv behavior are unchanged.
        if entry.path.lower().endswith(_JS_SOURCE_SUFFIXES):
            patterns += (_JS_DECLARATION,)
        if entry.path.lower().endswith(_TS_SOURCE_SUFFIXES):
            patterns += (_TS_TYPED_DECLARATION,)
        if entry.path.lower().endswith(b".py"):
            patterns += (_PY_TYPED_DECLARATION, _PY_COMMENTED_ASSIGNMENT)
        # Mask complete static templates before standalone block comments: a
        # documentation line beginning with /* inside a template is not a real
        # comment opener and must not hide assignments after the closing backtick.
        scan_content = (_mask_js_standalone_block_comments(_mask_js_static_multiline_templates(content))
                        if entry.path.lower().endswith(_JS_SOURCE_SUFFIXES) else content)
        matches = sorted((m for pattern in patterns for m in pattern.finditer(scan_content)), key=lambda m: m.start())
        # Python docstrings and other multiline string literals are data, not
        # executable assignments. Use Python's tokenizer only for this narrow
        # suppression; the rule itself remains an experimental byte heuristic.
        string_ranges = (_python_multiline_string_ranges(content)
                         if entry.path.lower().endswith(b".py") else ())
        range_starts = tuple(start for start, _ in string_ranges)
        for match in matches:
            if _placeholder(match.group("value")):
                continue
            line = content.count(b"\n", 0, match.start()) + 1
            span_index = bisect_right(range_starts, line) - 1
            if span_index >= 0 and line <= string_ranges[span_index][1]:
                continue
            if len(findings) >= MAX_FINDINGS:
                raise CodeGuardError("Credential assignment findings exceed the supported limit.")
            identity = hashlib.sha256(entry.path + b"\x00" + str(line).encode("ascii") + b"\x00" + match.group("key").lower()).hexdigest()
            findings.append({
                "schema_version": SCHEMA_VERSION,
                "finding_id": "git-assignment-" + identity[:24],
                "rule_id": "KLY-GIT-003",
                "rule_version": "0.1.0-experimental",
                "title": "Review a possible credential assignment in the Git index",
                "description": "An assignment resembles a credential. Its validity was not verified.",
                "severity": "medium",
                "confidence": "possible",
                "scope": "codeguard",
                "evidence": [{"type": "git-index-heuristic", "summary": "Credential-like assignment detected; value withheld.", "redacted": True}],
                "remediation": "Review the staged object locally; remove actual credentials and rotate them if exposed.",
                "metadata": {"path_sha256": path_hash, "line": line, "pattern": ("dotenv-unquoted" if match.re is _DOTENV_UNQUOTED else "dotenv-exported-quoted" if match.re is _DOTENV_EXPORTED_QUOTED else "dotenv-quoted-comment" if match.re is _DOTENV_QUOTED_COMMENT else "js-variable-declaration" if match.re is _JS_DECLARATION else "ts-typed-variable-declaration" if match.re is _TS_TYPED_DECLARATION else "py-typed-variable-declaration" if match.re is _PY_TYPED_DECLARATION else "py-quoted-inline-comment" if match.re is _PY_COMMENTED_ASSIGNMENT else "quoted-assignment")},
                "created_at": "2026-10-21T00:00:00Z",
            })
    return findings


def scanner(*, staged_only: bool = False) -> Scanner:
    return Scanner("git-index-secret-assignments-experimental", lambda context: run_secret_assignment_checks(context, staged_only=staged_only))
