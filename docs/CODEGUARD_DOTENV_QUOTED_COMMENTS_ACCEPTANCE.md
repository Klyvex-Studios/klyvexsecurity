# Dotenv inline-comment candidate acceptance

Stacked on PR #27. Requires upstream PRs #17-27. Experimental and default-off.

The bounded detector recognizes quoted assignments followed by inline comments in live dotenv files. Synthetic regression tests cover LF/CRLF, exported forms, template exclusions, stable redacted findings, and existing matcher compatibility.

Validation: push CI #39744646432 succeeded on Python 3.11 and 3.13 with unit tests, CLI smoke, and schema validation. Owner review is pending. Issue #5 remains open.
