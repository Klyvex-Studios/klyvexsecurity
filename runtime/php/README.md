# Klyvex Shield Runtime — PHP

The PHP runtime is planned as the first Shield Runtime implementation.

Initial responsibilities:

- application event instrumentation
- normalization into the shared event schema
- deterministic rule loading/evaluation
- feature extraction
- bounded correlation windows
- risk contributions
- incident creation
- local storage adapters

The PHP package must preserve the shared Klyvex concepts rather than inventing PHP-specific incident semantics.
