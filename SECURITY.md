# Security Policy

Klyvex Shield is itself security-sensitive software. Security issues affecting Klyvex should not be treated like ordinary feature bugs.

## Current development status

Klyvex Shield is pre-release. There is no stable supported release line yet.

## Reporting

A private vulnerability-reporting channel for public contributors has **not yet been finalized**. Until that process is defined, do not publish real exploitable Klyvex vulnerabilities in public issue content if doing so would expose users or credentials.

Before a public release, this file must be updated with:

- supported versions
- private reporting method
- expected acknowledgment/triage process
- disclosure coordination policy
- release/advisory process

## Security design expectations

Klyvex code should:

- avoid printing or storing complete secrets
- treat project files and rule packs as potentially hostile input
- fail safely on malformed input
- constrain filesystem access
- bound memory and processing where practical
- avoid unsafe deserialization
- avoid shell construction from untrusted data
- keep local-first behavior explicit
- test security regressions before release
