#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Validate Klyvex shared JSON Schemas and representative examples."""

from __future__ import annotations

import json
from pathlib import Path

try:
    from jsonschema import Draft202012Validator, FormatChecker
    from referencing import Registry, Resource
except ImportError as exc:  # pragma: no cover - developer setup guard
    raise SystemExit(
        "Schema validation requires jsonschema>=4.23,<5. "
        "Install it with: python -m pip install 'jsonschema>=4.23,<5'"
    ) from exc

ROOT = Path(__file__).resolve().parents[1]
SPEC_DIR = ROOT / "specification"
EXAMPLE_FILE = SPEC_DIR / "examples" / "representative.examples.json"

SCHEMAS = {
    "finding": "finding.schema.json",
    "event": "event.schema.json",
    "rule": "rule.schema.json",
    "risk": "risk.schema.json",
    "incident": "incident.schema.json",
}


def load_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def main() -> int:
    schemas = {name: load_json(SPEC_DIR / filename) for name, filename in SCHEMAS.items()}
    examples = load_json(EXAMPLE_FILE)

    missing_examples = sorted(set(SCHEMAS) - set(examples))
    extra_examples = sorted(set(examples) - set(SCHEMAS))
    if missing_examples or extra_examples:
        details = []
        if missing_examples:
            details.append(f"missing examples: {', '.join(missing_examples)}")
        if extra_examples:
            details.append(f"unknown examples: {', '.join(extra_examples)}")
        raise SystemExit("Example/schema mapping mismatch: " + "; ".join(details))

    registry = Registry()
    for name, schema in schemas.items():
        Draft202012Validator.check_schema(schema)
        schema_id = schema.get("$id")
        if not schema_id:
            raise SystemExit(f"{SCHEMAS[name]} is missing $id")
        registry = registry.with_resource(schema_id, Resource.from_contents(schema))

    failures: list[str] = []
    for name, schema in schemas.items():
        validator = Draft202012Validator(
            schema,
            registry=registry,
            format_checker=FormatChecker(),
        )
        errors = sorted(
            validator.iter_errors(examples[name]),
            key=lambda error: list(error.absolute_path),
        )
        for error in errors:
            path = ".".join(str(part) for part in error.absolute_path) or "<root>"
            failures.append(f"{name}: {path}: {error.message}")

    if failures:
        print("Schema validation failed:")
        for failure in failures:
            print(f"- {failure}")
        return 1

    print(f"Validated {len(schemas)} schemas and {len(examples)} representative examples.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
