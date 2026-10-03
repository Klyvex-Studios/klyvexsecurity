# Klyvex CodeGuard

CodeGuard is the pre-runtime side of Klyvex Shield.

Planned responsibilities:

- project discovery
- Git tracked/staged-file inspection
- secret and sensitive-file indicators
- deployment-artifact checks
- configuration review
- dependency inventory/advisory checks
- selected PHP and JavaScript/Node language-aware rules
- normalized finding generation
- full scan, watch, staged, and CI modes

## Planned internal layout

```text
codeguard/
├── core/
├── cli/
├── scanners/
├── rules/
└── tests/
```

Implementation should begin only after the shared schemas and first rule specifications are stable enough to test against.
