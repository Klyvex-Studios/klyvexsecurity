#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline build-time distiller for vulnerability Do's/Don'ts text into compact rule packs.

Parses extracted plain text or Markdown (including text extracted offline from PDFs via
`pdftotext`) into compact JSON rule packs bounded to <= 512 KiB so runtime scanners never
load raw PDFs or bloat RAM.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

MAX_INPUT_BYTES = 16 * 1024 * 1024
MAX_PDF_PAGES = 500
MAX_OUTPUT_BYTES = 512 * 1024
MAX_RULES_PER_PACK = 250

_HEADING_RE = re.compile(r"^(?:#{1,4}\s+|(?:\d+\.\d+(?:\.\d+)*|\d+\.)\s+)(?P<title>.+)$")
_RULE_ID_RE = re.compile(r"\b(KLY-[A-Z0-9]+-[0-9]{3})\b")
_CWE_RE = re.compile(r"\b(CWE-[0-9]+)\b")
_DO_RE = re.compile(r"^(?:[-*•]\s*)?(?:\*\*)?DO(?:\*\*)?[:\s]+(?P<text>.+)$", re.IGNORECASE)
_DONT_RE = re.compile(r"^(?:[-*•]\s*)?(?:\*\*)?(?:DON'T|DONT|DO NOT)(?:\*\*)?[:\s]+(?P<text>.+)$", re.IGNORECASE)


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


def distill_text(
    raw_text: str,
    *,
    pack_id: str,
    pack_version: str,
    default_category: str = "secure-coding",
    default_languages: tuple[str, ...] = ("php", "javascript", "typescript"),
    source_attribution: str = "Distilled offline from authorized vulnerability Do's/Don'ts reference.",
) -> dict[str, object]:
    """Extract compact, bounded Do/Don't rule entries from plain text or Markdown."""
    sections: list[tuple[str, list[str]]] = []
    current_title = "General Secure Coding"
    current_lines: list[str] = []

    for line in raw_text.splitlines():
        stripped = line.strip()
        heading = _HEADING_RE.match(stripped)
        if heading:
            if current_lines:
                sections.append((current_title, current_lines))
            current_title = heading.group("title").strip()
            current_lines = []
        elif stripped:
            current_lines.append(stripped)
    if current_lines:
        sections.append((current_title, current_lines))

    rules: list[dict[str, object]] = []
    seq = 1
    for title, lines in sections:
        dos: list[str] = []
        donts: list[str] = []
        cwes: list[str] = sorted({m.group(1) for line in (title, *lines) for m in _CWE_RE.finditer(line)})
        for line in lines:
            clean = line.replace("**", "").strip()
            m_dont = _DONT_RE.match(clean)
            if m_dont:
                donts.append(m_dont.group("text").strip()[:320])
                continue
            m_do = _DO_RE.match(clean)
            if m_do:
                dos.append(m_do.group("text").strip()[:320])

        if not dos or not donts:
            continue

        id_match = _RULE_ID_RE.search(title)
        rule_id = id_match.group(1) if id_match else f"KLY-DISTILL-{seq:03d}"
        seq += 1
        entry: dict[str, object] = {
            "id": rule_id,
            "version": "0.1.0",
            "title": re.sub(r"\s+", " ", title)[:160],
            "category": default_category,
            "languages": list(default_languages),
            "severity": "medium",
            "confidence_ceiling": "requires_review",
            "dos": dos[:10],
            "donts": donts[:10],
            "enabled_by_default": False,
        }
        if cwes:
            entry["cwe"] = cwes[:10]
        rules.append(entry)
        if len(rules) >= MAX_RULES_PER_PACK:
            break

    return {
        "schema_version": "0.1.0",
        "pack_id": pack_id,
        "pack_version": pack_version,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_attribution": source_attribution[:512],
        "rules": rules,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Distill extracted vulnerability Do's/Don'ts text into a compact Klyvex rule pack."
    )
    parser.add_argument("--input", required=True, help="Path to extracted UTF-8 text or Markdown file.")
    parser.add_argument("--output", required=True, help="Destination JSON rule-pack path.")
    parser.add_argument("--pack-id", default="distilled-dos-donts", help="Rule pack identifier.")
    parser.add_argument(
        "--pack-version",
        default=datetime.now(timezone.utc).strftime("%Y.%m.%d.1"),
        help="CalVer pack version (YYYY.MM.DD.N).",
    )
    args = parser.parse_args(argv)

    src = Path(args.input)
    if not src.is_file() or src.is_symlink():
        print("Error: --input must be an existing regular non-symlink PDF, text, or Markdown file.", file=sys.stderr)
        return 2
    if src.stat().st_size > MAX_INPUT_BYTES:
        print(f"Error: input exceeds {MAX_INPUT_BYTES} byte safety bound.", file=sys.stderr)
        return 2
    if src.suffix.lower() == ".pdf":
        try:
            raw_text = _extract_pdf_text_bounded(src)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            print(f"Error: failed to extract PDF text offline: {exc}", file=sys.stderr)
            return 2
    else:
        raw_text = src.read_bytes().decode("utf-8", errors="replace")

    pack = distill_text(
        raw_text,
        pack_id=args.pack_id,
        pack_version=args.pack_version,
    )
    rendered = json.dumps(pack, indent=2, ensure_ascii=True) + "\n"
    if len(rendered.encode("utf-8")) > MAX_OUTPUT_BYTES:
        print(f"Error: distilled pack exceeds {MAX_OUTPUT_BYTES} byte limit.", file=sys.stderr)
        return 2

    dst = Path(args.output)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(rendered, encoding="utf-8")
    print(f"Wrote {dst} ({len(pack['rules'])} rules, {len(rendered.encode('utf-8'))} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
