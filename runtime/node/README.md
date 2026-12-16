# Klyvex Shield Runtime — Node.js

The Node.js runtime will follow the PHP Runtime MVP and implement the same shared event, rule, risk, and incident concepts natively for Node applications.

Primary parity requirements:

- equivalent normalized event semantics
- compatible rule identifiers/versions
- equivalent confidence and severity meanings
- equivalent risk contribution semantics
- equivalent incident structures
- shared test scenarios where behavior should match

Node-specific framework adapters may differ, but the shared specification must not drift.
