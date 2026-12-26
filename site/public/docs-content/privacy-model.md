# Privacy Model

## Principle

Klyvex Shield should collect the minimum information required to establish security evidence. Developer consent does not justify collecting data that is unnecessary for detection.

## Local-first default

Core CodeGuard and Shield Runtime operation should not require source code, findings, or telemetry to leave the user's environment.

Any future cloud synchronization must be explicit and documented.

## Data that should not be stored by default

- Plaintext passwords.
- Authorization headers.
- Session cookies.
- Raw session tokens.
- API keys.
- Private keys.
- Full `.env` contents.
- Full request bodies unless a narrowly defined opt-in feature explicitly requires them.
- Unnecessary personal profile data.

## Preferred runtime fields

Where required for detection, runtime records may include:

- timestamp
- event type
- normalized route or route class
- HTTP method
- coarse status category
- rule-relevant security state
- pseudonymous source key
- pseudonymous account key where needed
- pseudonymous session key where needed
- bounded numeric counters/features
- evidence references
- rule and ruleset versions

## Pseudonymization

Raw account names, emails, IP addresses, or session identifiers should not automatically become durable incident data.

Where correlation needs identity continuity, prefer a configurable pseudonymous representation. The exact keyed-hash strategy and key management must be specified before runtime implementation.

## Secret findings

When CodeGuard detects a credential-like value, evidence should identify location and type without repeating the secret.

Preferred evidence:

```text
path: config/example.php
line: 18
type: credential-like token
preview: sk_...9f2
```

Avoid storing or printing the complete matched value.

## Retention

Runtime retention must be configurable and bounded. v0.1 should define separate retention for:

- raw normalized events
- derived signals
- incidents
- audit/configuration metadata

The product should prefer retaining derived evidence over unnecessary raw payloads.

## Future hosted services

A future Klyvex Hub must document:

- what leaves the application
- transport security
- tenancy isolation
- retention
- deletion
- regional/storage considerations
- access controls
- diagnostic access

Hosted services are out of scope for the initial local-first core.
