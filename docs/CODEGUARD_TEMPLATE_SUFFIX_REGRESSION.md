# Dotenv template suffix regression (Issue #5)

The default-off Git-index candidate detector excludes known template markers when they form a complete dot-delimited component anywhere after `.env.`. This covers both `.env.example.local` and `.env.production.example`, without excluding similarly named live candidates such as `.env.production.examplex`.

The change is limited to template classification; it does not read working-tree files, change severity, reveal values or paths, or enable the rule. Synthetic regression tests cover positive and negative classification. Full Python 3.11/3.13 CI and human review are required before merging PR #27. The PR is stacked on #26 through #17; Issue #5 remains open.
