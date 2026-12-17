## Summary

<!-- Briefly describe what this PR changes and why. -->

Closes #

## Changes Made

-
-

## Verification

<!-- List the exact local test and lint commands you ran and their outcomes. -->

- [ ] `python -B scripts/validate_schemas.py`
- [ ] `ruff check --select E9,F63,F7,F82 codeguard scripts tests`
- [ ] `python -B -m compileall -q codeguard scripts tests`
- [ ] Relevant Python unit tests (`codeguard/tests` and/or `tests/`)
- [ ] Relevant PHP / Node.js tests (if `runtime/php`, `runtime/node`, or `.github/scripts` modified)

## Security, Privacy & Governance Checklist

- [ ] **No raw secrets or PII:** All fixtures, logs, findings, and telemetry are 100% synthetic and properly redacted.
- [ ] **Fail-closed & bounded:** Malformed inputs, untrusted paths/symlinks, and resource caps are enforced safely.
- [ ] **Strictly defensive:** No external probing, offensive, or retaliatory behavior introduced.
- [ ] **Licensing & SPDX:** New core source files include `SPDX-License-Identifier: MPL-2.0`; CC-BY-4.0 advisory data remains strictly separated under `intelligence/advisories/`.
- [ ] **Documentation updated:** README, docs, schemas, or coverage-boundary notes updated where applicable.
