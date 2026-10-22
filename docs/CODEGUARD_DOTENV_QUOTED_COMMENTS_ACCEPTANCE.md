# Dotenv inline-comment candidate acceptance

Stacked on PR #27. Requires upstream PRs #17-27. Experimental and default-off.

The bounded detector recognizes quoted assignments followed by inline comments in live dotenv files. Synthetic regression tests cover LF/CRLF, exported forms, template exclusions, stable redacted findings, and existing matcher compatibility.

Validation: run Python unittest discovery, CodeGuard CLI smoke, and schema validation. Await CI and owner review. Issue #5 remains open.
