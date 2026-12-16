# v0.1 Success Criteria

The feasibility study requires measurable success criteria. The categories below are fixed; numeric targets must be finalized before release hardening.

## Detection quality

For every default-enabled rule record:

- true-positive fixtures
- safe/negative fixtures
- regression fixtures for known false positives
- known unsupported cases
- measured false-positive observations from representative test projects

Target values: **TBD after baseline measurements.**

## Secret safety

Release requirement:

- no full secret value should be required in a finding
- secret scanners must redact matched values in CLI and machine-readable output
- test fixtures must explicitly verify redaction

## CodeGuard performance

Measure at minimum:

- full-scan duration on small, medium, and large fixture repositories
- incremental rescan latency for one-file changes
- peak memory usage
- startup time

Numeric performance budgets: **TBD after prototype baseline.**

## Runtime overhead

Measure at minimum:

- request/event instrumentation overhead
- correlation/rule evaluation overhead
- memory/storage growth under sustained events

PHP and Node budgets should be recorded separately.

Numeric overhead budgets: **TBD after prototype baseline.**

## Explainability

Every released finding/incident must expose:

- rule ID and version
- severity
- confidence
- evidence summary
- remediation direction
- coverage/uncertainty where material

## Local-first operation

Release requirement:

- CodeGuard core works without a Klyvex-managed service
- Runtime core works without a Klyvex-managed service
- AI credentials are not required

## Cross-language consistency

Before Node Runtime release, shared PHP/Node parity scenarios must produce conceptually compatible normalized events, rule results, risk contributions, and incidents.

## Package/distribution health

Measure:

- package size
- dependency count
- dependency audit state
- install time where practical

Raw research datasets and unrelated development artifacts must not ship in runtime packages.

## Release decision

v0.1 is not considered successful solely because it runs. Release readiness requires acceptable detection quality, explainability, privacy behavior, measured overhead, tested boundaries, and documentation.
