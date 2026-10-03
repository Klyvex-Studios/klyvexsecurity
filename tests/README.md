# Klyvex Shared Tests

Testing is part of the product definition, not an afterthought.

Planned structure:

```text
tests/
├── fixtures/
├── safe/
├── vulnerable/
├── runtime-scenarios/
└── parity/
```

## Static rule tests

Every enabled CodeGuard rule should include:

- vulnerable fixtures that must match
- safe fixtures that must not match
- regression fixtures for known false positives
- stable expected finding fields
- redaction checks where secrets are involved

## Runtime tests

Runtime detections should use authorized or synthetic event sequences with expected outcomes.

A runtime scenario should define:

- input events
- time relationships
- correlation keys
- active rule versions
- expected risk contributions
- expected incident/no-incident result

## PHP/Node parity

Shared scenarios should be replayed against both implementations where semantics are intended to match. Framework adapters may differ, but normalized output should remain compatible.

## Performance

Benchmarks should eventually cover:

- full-scan duration
- incremental-watch latency
- memory usage
- large-repository behavior
- PHP runtime request overhead
- Node runtime request overhead
- incident/correlation storage growth
