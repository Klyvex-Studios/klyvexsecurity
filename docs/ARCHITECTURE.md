# Architecture

## System overview

Klyvex Shield is divided into layers so that scanning, runtime monitoring, intelligence, and future hosted features can evolve independently.

```text
Developer project
   |
   +--> CodeGuard CLI
   |      +--> project discovery
   |      +--> Git scanners
   |      +--> secret/sensitive-file scanners
   |      +--> configuration scanners
   |      +--> dependency inventory
   |      +--> language-aware analyzers
   |      +--> finding engine
   |
   +--> Shield Runtime
          +--> event instrumentation
          +--> normalization
          +--> deterministic rules
          +--> correlation
          +--> risk engine
          +--> incident engine
          +--> local storage

Shared specification
   +--> finding schema
   +--> event schema
   +--> rule schema
   +--> risk schema
   +--> incident schema

Shared intelligence
   +--> rule packs
   +--> classifications
   +--> severity/confidence definitions
   +--> remediation metadata
   +--> advisory metadata

Optional future layers
   +--> AI/RAG investigation assistance
   +--> hosted Klyvex Hub
   +--> centrally managed intelligence
```

## CodeGuard

CodeGuard operates on the developer-controlled project state. It should be able to inspect:

- Repository metadata and tracked/staged files.
- Project files and configuration.
- Dependency manifests and lockfiles.
- Known sensitive artifacts.
- Selected language/framework-aware security patterns.

CodeGuard should emit normalized `Finding` records and should support four modes:

- full scan
- development/watch
- staged/pre-commit
- CI

## Shield Runtime

Runtime observes explicit security-relevant application events rather than attempting to infer everything from network traffic alone.

Initial event families:

- Authentication.
- Authorization.
- Requests.
- Sessions.
- Administrative actions.

Flow:

```text
application event
   -> normalization
   -> rule evaluation
   -> signal/risk contribution
   -> correlation window
   -> incident decision
   -> explainable incident record
```

## Correlation

Individual events should not automatically become incidents. Correlation should group evidence through configurable keys and windows such as:

- source identity/pseudonymous source key
- account identity/pseudonymous account key
- session
- route/resource
- time window
- rule family

The engine must preserve the reasons that contributed to a classification and avoid double-counting duplicate evidence.

## Shared specification

The shared JSON schemas are the compatibility contract between CodeGuard, PHP Runtime, Node Runtime, tests, and any future Hub.

Implementations may use language-native objects internally, but serialized output must remain conceptually compatible.

## Package strategy

PHP and Node are separate implementations.

Possible future package names:

- Composer: `klyvex/shield-php`
- npm: `@klyvex/shield-node`

CodeGuard distribution is intentionally not finalized in this bootstrap. Its language/runtime packaging should be selected after the CLI architecture is prototyped.

## Storage

v0.1 is local-first. Runtime storage must be adapter-based so an application can choose an appropriate local store. The core must not require Klyvex infrastructure.

Storage interfaces should support:

- normalized events where retention is necessary
- findings
- incident timelines
- risk summaries
- rule-pack version metadata

Storage must not require raw passwords, API secrets, session cookies, or authorization headers.

## Future Hub boundary

A future Klyvex Hub may provide multi-application dashboards, rule distribution, notifications, hosted intelligence, or optional AI investigation. None of these are prerequisites for core scanning or detection.
