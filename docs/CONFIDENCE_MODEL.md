# Confidence Model

Klyvex must distinguish what it can directly verify from what merely looks suspicious.

## Confidence levels

### Confirmed

The condition is directly verifiable within the scanner/runtime scope and the evidence is sufficient for the precise claim being made.

Example: a file named `.env.production` is tracked by Git and matches the configured sensitive-file rule. Klyvex can confirm that the file is tracked. It does not automatically claim every value in the file is valid or exploitable.

### Likely

Strong evidence supports a security concern, but some application context remains unknown.

Example: untrusted request data is concatenated into a SQL query string and reaches a database execution API, with no recognized parameterization on the observed path.

### Possible

A risky pattern exists, but context may make it safe.

Example: a dynamic execution function is present near externally influenced data, but CodeGuard cannot prove that the external value reaches the execution sink.

### Requires Review

Klyvex found evidence relevant to a rule but lacks enough context to make a stronger conclusion.

Example: a sensitive route appears to have no application-level limiter, but protection may exist at a reverse proxy, CDN, API gateway, or hosting layer.

## Rules for confidence

- Confidence describes **evidence quality**, not business impact.
- Severity and confidence are separate fields.
- A critical-severity possibility may still require review.
- A high-confidence finding may be low severity.
- A scanner must not promote a finding to Confirmed merely because a pattern is common.
- Rules should define the minimum evidence required for each confidence level they can emit.

## Evidence preservation

Every finding should retain enough structured evidence to explain why the confidence level was selected without storing unnecessary secrets or private data.
