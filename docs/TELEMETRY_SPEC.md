# Runtime Telemetry Specification

## Goal

Shield Runtime observes application-level security events while minimizing data collection.

Telemetry is not intended to reproduce full request logs or application analytics. Events should contain only fields needed for deterministic rules, correlation, incident evidence, and debugging of the security engine.

## Event families

### Authentication

Examples:

- login success
- login failure
- password-reset request
- password-reset failure
- MFA-related result where supported

Suggested normalized features:

- timestamp
- normalized event subtype
- pseudonymous account key where needed
- pseudonymous source key where needed
- success/failure
- coarse failure reason where safe
- route identifier

### Authorization

Examples:

- protected-resource access denied
- role/permission denial
- repeated access attempts

Suggested features:

- timestamp
- pseudonymous actor/account key where needed
- resource/route class
- permission class
- outcome

### Requests

Runtime should not become a full packet/request recorder.

Potential features:

- method
- normalized route
- status category
- malformed-request indicator
- application error category
- selected rule-derived booleans/counts

### Sessions

Examples:

- session created
- session rotated
- session invalidated
- logout
- suspicious security-relevant transition

Raw session IDs/cookies must not be stored by default. Correlation should use a pseudonymous key when session continuity is required.

### Administration

Examples:

- admin login failure/success
- sensitive administrative action
- repeated denied admin access

## Correlation keys

Correlation keys should be configurable and privacy-preserving. Candidate keys:

- source key
- account key
- session key
- route/resource key
- tenant/application key

## Prohibited-by-default raw data

- passwords
- API secrets
- authorization headers
- cookies
- raw session tokens
- private keys
- complete request bodies

## Event processing

```text
application signal
 -> normalize
 -> redact/minimize
 -> assign event type/version
 -> evaluate relevant deterministic rules
 -> update bounded correlation state
 -> emit signals/risk contributions
 -> create/update incident if thresholds are met
```

## Runtime tuning

Thresholds and time windows must be configurable within safe bounds. Rule output must record the rule version and relevant threshold values so an incident can be reproduced and explained.
