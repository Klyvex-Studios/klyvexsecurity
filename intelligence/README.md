# Klyvex Intelligence

This directory will contain compact, versioned security intelligence used by CodeGuard and Shield Runtime.

Planned contents:

```text
intelligence/
├── rules/
├── classifications/
├── advisories/
└── remediation/
```

## Principles

- Rules must be versioned.
- Intelligence must be compact enough to distribute with or alongside packages.
- Raw research datasets, packet captures, screenshots, and large development artifacts do not belong in release packages.
- Dependency vulnerability intelligence must have an independently updateable strategy.
- Every enabled rule should be traceable to tests and documented evidence.
- Optional future model/intelligence packs must not become mandatory for the local deterministic core.
