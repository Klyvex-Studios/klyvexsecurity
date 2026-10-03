# Klyvex Shared Specification

The files in this directory define the language-neutral interchange contract shared by CodeGuard, the PHP runtime, and the Node.js runtime.

## Current schema version

The initial contract version is `0.1.0`.

Every top-level Klyvex object carries a required `schema_version`. This version describes the shape and semantics of the envelope itself. It is separate from domain-specific versions such as:

- `rule.version` / `rule_version` — the version of a detection rule;
- `event_version` — the version of an event definition emitted by an instrumentation adapter;
- `model_version` — the version of the deterministic risk model.

## Compatibility policy

Before v1.0, schemas may still evolve, but changes must be deliberate and accompanied by updated examples/tests.

The intended versioning discipline is:

- **patch** — clarification or backwards-compatible constraint/documentation correction;
- **minor** — additive backwards-compatible fields/values where existing consumers can safely ignore them;
- **major** — breaking structural or semantic changes requiring coordinated PHP/Node/CodeGuard updates.

A producer must not silently emit a different semantic structure under the same schema version.

## Shared objects

- `finding.schema.json` — static/runtime security finding envelope.
- `event.schema.json` — normalized application-security telemetry event.
- `rule.schema.json` — deterministic rule definition metadata.
- `risk.schema.json` — explainable risk score and its contributions.
- `incident.schema.json` — correlated incident/timeline object referencing risk and evidence.

## Privacy and evidence rules

The schemas do not require passwords, raw authorization headers, session cookies/tokens, API keys, private keys, or full environment-file contents. Implementations must preserve the privacy model even where an open-ended `metadata` or evidence field technically permits arbitrary values.

Evidence values should be minimized and redacted whenever they could contain a secret. Identifiers used for runtime continuity should be pseudonymous where the implementation needs continuity without retaining the original identity value.

## Cross-language parity

PHP and Node implementations may use different internal classes and framework adapters, but equivalent inputs must map to equivalent normalized concepts:

- the same event types and field meanings;
- the same rule IDs/versions;
- the same confidence/severity vocabulary;
- the same risk contribution semantics;
- the same incident status/classification meanings.

Language-specific internal fields should not be added to the shared schema merely for implementation convenience. Use documented metadata only when the data is genuinely optional and interoperability is preserved.

## Representative examples

`examples/representative.examples.json` contains one representative object for each schema. The examples use synthetic identifiers/data only and are intended to exercise cross-schema references without introducing real secrets.

## Validation

Install the validator dependency and run:

```bash
python -m pip install "jsonschema>=4.23,<5"
python scripts/validate_schemas.py
```

The validation script checks that all five schemas are valid JSON Schema 2020-12 documents and that every representative example validates against its matching schema, including the incident-to-risk reference.
