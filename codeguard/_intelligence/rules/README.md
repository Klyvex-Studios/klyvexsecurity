# Klyvex Deterministic Rule Packs (`intelligence/rules/`)

This directory stores compact, audited, **build-time-distilled** deterministic rule definitions (`*.json`) validated against [`schema.json`](schema.json).

## Build-Time Distillation vs. Zero-RAM Runtime Execution

When adding security knowledge from external vulnerability PDFs, checklists, or Do's/Don'ts documents:

1. **Never ship raw PDFs or parse PDFs during `klyvex scan` / `ShieldRuntime`:** PDF parsing libraries and raw documents bloat packages and spike RAM.
2. **Distill offline at authoring time:** Extract text from external PDFs offline (e.g., via `pdftotext` or a build-time script) and run `python -B scripts/distill_rule_pack.py --input <extracted.txt|md> --output intelligence/rules/<pack>.json`.
3. **Keep packs compact & bounded:** Hard cap of `512 KiB` per rule-pack JSON file (`max_rules <= 250` per pack). CodeGuard loads only the active deterministic rule set in memory (`< 5 MiB` Python heap overhead).
4. **Enforce admission gates before enabling:** Every distilled rule starts with `enabled_by_default: false` (`experimental_hold`) until verified with synthetic TP, TN, and FP-regression fixtures (`docs/RULE_SPECIFICATION.md`).
