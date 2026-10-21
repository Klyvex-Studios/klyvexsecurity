# CodeGuard Git-index reader failure-path verification

This document records the bounded regression checkpoint for Issue #5 on the existing PR #22 branch. It does not enable credential scanning.

The new synthetic tests cover Git launch failure, nonzero exit, exact output-limit acceptance, over-limit termination and cleanup, missing stdout, stream-read errors, and malformed records. They assert that fixed diagnostics do not echo synthetic input markers and that stream handles are closed or processes are reaped when appropriate.

The tests supplement the existing 10-second timeout and bounded-read checks. They use mocks and synthetic data only, with no network requests, source disclosure or changes to scanning policy.

**Acceptance:** Python 3.11 and 3.13 unit-test matrix, schema validation and CLI smoke tests must pass on the resulting PR head. This remains partial Issue #5 work, stacked on PR #21 and its prerequisites. It must not be merged independently until upstream dependencies land.
