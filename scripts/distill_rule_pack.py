#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline build-time distiller for vulnerability PDFs/guides into compact rule packs.

Supports both explicit Do/Don't checklists and real-world OWASP/CWE/ASVS/postmortem
documents (e.g., IDOR/BOLA, race conditions, multi-file taint/ORM, stored/DOM XSS,
upstream headers/proxies, exposed backups/PII) with zero LLM/API calls and strict
memory bounds (<= 512 KiB output JSON; runtime scanners never load raw PDFs).
"""
from __future__ import annotations

import argparse
import gc
import json
import re
import shutil
import subprocess
import sys
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_PDF_PAGES = 500
MAX_FILES_PER_BATCH = 50
MAX_OUTPUT_BYTES = 512 * 1024
MAX_RULES_PER_PACK = 250

_HEADING_RE = re.compile(
    r"^(?:#{1,4}\s+|(?:\d+\.\d+(?:\.\d+)*|\d+\.)\s+|"
    r"(?:API|A)[0-9]{1,2}:[0-9]{4}\s+|CWE-[0-9]+[:\s-]+)"
    r"(?P<title>.+)$"
)
_RULE_ID_RE = re.compile(r"\b(KLY-[A-Z0-9]+-[0-9]{3})\b")
_CWE_RE = re.compile(r"\b(CWE-[0-9]+)\b")
_OWASP_RE = re.compile(r"\b((?:API|A)[0-9]{1,2}:[0-9]{4})\b")

_DO_RE = re.compile(
    r"^(?:[-*•]\s*)?(?:\*\*)?(?:DO|ALWAYS|ENFORCE|VERIFY|VALIDATE|USE|REQUIRE|SANITIZE|ESCAPE|ROTATE)(?:\*\*)?[:\s]+(?P<text>.+)$",
    re.IGNORECASE,
)
_DONT_RE = re.compile(
    r"^(?:[-*•]\s*)?(?:\*\*)?(?:DON'T|DONT|DO NOT|NEVER|AVOID|BAD|VULNERABLE|INSECURE)(?:\*\*)?[:\s]+(?P<text>.+)$",
    re.IGNORECASE,
)
_DONT_SECTION_RE = re.compile(
    r"^(?:#{1,6}\s*)?(?:vulnerable|insecure|anti-?pattern|risk|what\s+goes\s+wrong|bad\s+practice|don'?ts?)\b[:\s-]*$",
    re.IGNORECASE,
)
_DO_SECTION_RE = re.compile(
    r"^(?:#{1,6}\s*)?(?:how\s+to\s+prevent|remediation|mitigation|recommendation|best\s+practices?|secure\s+coding|prevention|dos?)\b[:\s-]*$",
    re.IGNORECASE,
)
_BULLET_RE = re.compile(r"^(?:[-*•]|\d+[.)])\s+(?P<text>.+)$")

_CATEGORY_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\b(?:idor|bola|broken\s+object\s+level|cwe-639|cwe-284|cwe-285|authorization|access\s+control|ownership)\b", re.I), "authorization", "high"),
    (re.compile(r"\b(?:race\s+condition|toctou|concurrency|double[\s-]spend|cwe-362|idempotency)\b", re.I), "race-condition", "high"),
    (re.compile(r"\b(?:sql\s+injection|sqli|cwe-89|raw\s+query|orm\s+injection)\b", re.I), "sql-injection", "critical"),
    (re.compile(r"\b(?:dom\s+xss|stored\s+xss|cross-site\s+scripting|xss|cwe-79)\b", re.I), "xss", "high"),
    (re.compile(r"\b(?:ssrf|server-side\s+request\s+forgery|cwe-918|metadata\s+service)\b", re.I), "ssrf", "high"),
    (re.compile(r"\b(?:deserializ|unserialize|pickle|cwe-502|gadget)\b", re.I), "deserialization", "critical"),
    (re.compile(r"\b(?:csrf|cwe-352|samesite)\b", re.I), "csrf", "high"),
    (re.compile(r"\b(?:path\s+traversal|cwe-22|file\s+upload|cwe-434)\b", re.I), "file-handling", "high"),
    (re.compile(r"\b(?:rate\s+limit|brute\s+force|cwe-307|credential\s+stuffing)\b", re.I), "rate-limiting", "high"),
    (re.compile(r"\b(?:tls|https|hsts|proxy|reverse\s+proxy|waf|cdn|csp|header|cookie\s+flag)\b", re.I), "transport-and-headers", "medium"),
    (re.compile(r"\b(?:session|fixation|cwe-384|jwt|token)\b", re.I), "session-security", "high"),
    (re.compile(r"\b(?:pii|passport|leak|dump|backup|\.env|bucket|s3|secret|cwe-200|cwe-312|cwe-798)\b", re.I), "sensitive-exposure", "high"),
)


def _infer_category_severity(text: str, default_category: str) -> tuple[str, str]:
    for pattern, category, severity in _CATEGORY_RULES:
        if pattern.search(text):
            return category, severity
    return default_category, "medium"


def _extract_pdf_text_bounded(pdf_path: Path) -> str:
    """Extract text page-by-page from an offline PDF without keeping page objects in RAM."""
    try:
        try:
            import pymupdf as pdf_mod  # Optional build-time dependency; never required at runtime.
        except ImportError:
            import fitz as pdf_mod

        chunks: list[str] = []
        total_chars = 0
        with pdf_mod.open(str(pdf_path)) as doc:
            for page_idx, page in enumerate(doc):
                if page_idx >= MAX_PDF_PAGES:
                    break
                text = page.get_text("text")
                if text:
                    chunks.append(text)
                    total_chars += len(text)
                    if total_chars >= MAX_INPUT_BYTES:
                        break
        return "\n".join(chunks)
    except ImportError:
        pdftotext = shutil.which("pdftotext")
        if pdftotext is None:
            raise RuntimeError(
                "PDF input requires optional PyMuPDF (`pip install pymupdf`) or `pdftotext` offline."
            ) from None
        proc = subprocess.run(
            [pdftotext, "-l", str(MAX_PDF_PAGES), str(pdf_path), "-"],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
        return proc.stdout[:MAX_INPUT_BYTES]


def _add_unique(bucket: list[str], candidate: str, limit: int = 10) -> None:
    cleaned = re.sub(r"\s+", " ", candidate).strip()[:320]
    if len(cleaned) >= 5 and cleaned not in bucket and len(bucket) < limit:
        bucket.append(cleaned)


def distill_sections(
    raw_text: str,
    *,
    default_category: str = "secure-coding",
    default_languages: tuple[str, ...] = ("php", "javascript", "typescript"),
    start_seq: int = 1,
) -> list[dict[str, object]]:
    """Extract compact, bounded Do/Don't rule entries from plain text or Markdown."""
    sections: list[tuple[str, list[str]]] = []
    current_title = "General Secure Coding"
    current_lines: list[str] = []

    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        heading = _HEADING_RE.match(stripped)
        if heading and not _DONT_SECTION_RE.match(stripped) and not _DO_SECTION_RE.match(stripped):
            if current_lines:
                sections.append((current_title, current_lines))
            current_title = stripped if _OWASP_RE.match(stripped) or stripped.startswith("CWE-") else heading.group("title").strip()
            current_lines = []
        else:
            current_lines.append(stripped)
    if current_lines:
        sections.append((current_title, current_lines))

    rules: list[dict[str, object]] = []
    seq = start_seq
    for title, lines in sections:
        dos: list[str] = []
        donts: list[str] = []
        section_mode: str | None = None
        combined_text = "\n".join((title, *lines))
        cwes = sorted({m.group(1) for m in _CWE_RE.finditer(combined_text)})
        owasps = sorted({m.group(1) for m in _OWASP_RE.finditer(combined_text)})

        for line in lines:
            clean = line.replace("**", "").strip()
            if _DONT_SECTION_RE.match(clean):
                section_mode = "dont"
                continue
            if _DO_SECTION_RE.match(clean):
                section_mode = "do"
                continue

            m_dont = _DONT_RE.match(clean)
            if m_dont:
                prefix = clean.split(":", 1)[0].split(None, 1)[0].upper()
                text_val = clean if prefix in {"NEVER", "AVOID"} else m_dont.group("text")
                _add_unique(donts, text_val)
                continue

            m_do = _DO_RE.match(clean)
            if m_do:
                prefix = clean.split(":", 1)[0].split(None, 1)[0].upper()
                text_val = clean if prefix in {"ALWAYS", "ENFORCE", "VERIFY", "VALIDATE", "USE", "REQUIRE", "SANITIZE", "ESCAPE", "ROTATE"} else m_do.group("text")
                _add_unique(dos, text_val)
                continue

            if section_mode in {"dont", "do"}:
                bullet = _BULLET_RE.match(clean)
                candidate = bullet.group("text") if bullet else clean
                if len(candidate) >= 12:
                    _add_unique(donts if section_mode == "dont" else dos, candidate)

        if not dos or not donts:
            continue

        id_match = _RULE_ID_RE.search(title)
        rule_id = id_match.group(1) if id_match else f"KLY-DISTILL-{seq:03d}"
        seq += 1
        category, severity = _infer_category_severity(combined_text, default_category)
        entry: dict[str, object] = {
            "id": rule_id,
            "version": "0.1.0",
            "title": re.sub(r"\s+", " ", title)[:160],
            "category": category,
            "languages": list(default_languages),
            "severity": severity,
            "confidence_ceiling": "requires_review",
            "dos": dos,
            "donts": donts,
            "enabled_by_default": False,
        }
        if cwes:
            entry["cwe"] = cwes[:10]
        if owasps:
            entry["owasp"] = owasps[:10]
        rules.append(entry)
        if len(rules) >= MAX_RULES_PER_PACK:
            break

    return rules


def distill_text(
    raw_text: str,
    *,
    pack_id: str,
    pack_version: str,
    default_category: str = "secure-coding",
    default_languages: tuple[str, ...] = ("php", "javascript", "typescript"),
    source_attribution: str = "Distilled offline from authorized vulnerability Do's/Don'ts reference.",
) -> dict[str, object]:
    """Build a complete schema-valid rule pack dictionary from raw extracted text."""
    rules = distill_sections(
        raw_text,
        default_category=default_category,
        default_languages=default_languages,
    )
    return {
        "schema_version": "0.1.0",
        "pack_id": pack_id,
        "pack_version": pack_version,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_attribution": source_attribution[:512],
        "rules": rules,
    }


def _read_source_text(src: Path) -> str:
    if src.stat().st_size > MAX_INPUT_BYTES:
        raise ValueError(f"{src.name} exceeds {MAX_INPUT_BYTES} byte safety bound.")
    if src.suffix.lower() == ".pdf":
        return _extract_pdf_text_bounded(src)
    return src.read_bytes().decode("utf-8", errors="replace")


def _collect_sources(input_path: str | None, input_dir: str | None) -> list[Path]:
    sources: list[Path] = []
    if input_path:
        src = Path(input_path)
        if not src.is_file() or src.is_symlink():
            raise ValueError("--input must be an existing regular non-symlink PDF, text, or Markdown file.")
        sources.append(src)
    if input_dir:
        folder = Path(input_dir)
        if not folder.is_dir() or folder.is_symlink():
            raise ValueError("--input-dir must be an existing non-symlink directory.")
        for item in sorted(folder.iterdir()):
            if item.is_symlink() or not item.is_file():
                continue
            if item.suffix.lower() in {".pdf", ".md", ".txt"}:
                sources.append(item)
                if len(sources) >= MAX_FILES_PER_BATCH:
                    break
    if not sources:
        raise ValueError("Provide --input or --input-dir containing at least one .pdf, .md, or .txt file.")
    return sources


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Distill vulnerability PDFs/guides offline into compact Klyvex JSON rule packs."
    )
    parser.add_argument("--input", default=None, help="Path to a single .pdf, .md, or .txt file.")
    parser.add_argument("--input-dir", default=None, help="Directory of .pdf/.md/.txt files to batch-distill.")
    parser.add_argument("--output", required=True, help="Destination JSON rule-pack path.")
    parser.add_argument("--pack-id", default="distilled-dos-donts", help="Rule pack identifier.")
    parser.add_argument(
        "--pack-version",
        default=datetime.now(timezone.utc).strftime("%Y.%m.%d.1"),
        help="CalVer pack version (YYYY.MM.DD.N).",
    )
    parser.add_argument("--measure-ram", action="store_true", help="Print peak traced Python RAM in MiB.")
    args = parser.parse_args(argv)

    if args.measure_ram:
        tracemalloc.start()

    try:
        sources = _collect_sources(args.input, args.input_dir)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    all_rules: list[dict[str, object]] = []
    seen_titles: set[str] = set()
    seq = 1
    for src in sources:
        try:
            raw_text = _read_source_text(src)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            print(f"Error: failed to read {src.name}: {exc}", file=sys.stderr)
            return 2

        extracted = distill_sections(raw_text, start_seq=seq)
        del raw_text
        gc.collect()
        for rule in extracted:
            key = str(rule["title"]).lower()
            if key in seen_titles:
                continue
            seen_titles.add(key)
            if str(rule["id"]).startswith("KLY-DISTILL-"):
                rule["id"] = f"KLY-DISTILL-{seq:03d}"
                seq += 1
            all_rules.append(rule)
            if len(all_rules) >= MAX_RULES_PER_PACK:
                break
        if len(all_rules) >= MAX_RULES_PER_PACK:
            break

    pack = {
        "schema_version": "0.1.0",
        "pack_id": args.pack_id,
        "pack_version": args.pack_version,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_attribution": "Distilled offline from authorized vulnerability Do's/Don'ts references.",
        "rules": all_rules,
    }
    rendered = json.dumps(pack, indent=2, ensure_ascii=True) + "\n"
    if len(rendered.encode("utf-8")) > MAX_OUTPUT_BYTES:
        print(f"Error: distilled pack exceeds {MAX_OUTPUT_BYTES} byte limit.", file=sys.stderr)
        return 2

    dst = Path(args.output)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(rendered, encoding="utf-8")
    msg = f"Wrote {dst} ({len(all_rules)} rules, {len(rendered.encode('utf-8'))} bytes)"
    if args.measure_ram:
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        msg += f" [peak_ram={peak / 1048576:.2f} MiB]"
    print(msg)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
