# v0.1 Success Criteria

The feasibility study requires measurable success criteria. The categories below are fixed; numeric targets must be finalized before release hardening.

## Detection quality

For every default-enabled rule record:

- true-positive fixtures
- safe/negative fixtures
- regression fixtures for known false positives
- known unsupported cases
- measured false-positive observations from representative test projects

Target values (v0.1 measured baseline in [`docs/VALIDATION_AND_FP_REPORT.md`](VALIDATION_AND_FP_REPORT.md)):

- **Minimum synthetic precision / recall for `default_on_ready` rules:** `>= 0.98` precision and `>= 0.95` recall on the labeled synthetic validation corpus; **v0.1 measured:** `1.0000` precision and `1.0000` recall across **133 labeled synthetic cases** (`TP=58, FP=0, TN=75, FN=0`) covering all **20 implemented rules** (15 CodeGuard static + 5 Shield Runtime).
- **Secret / PII leak tolerance:** `0` raw leaks across all findings, runtime events, incidents, and logs (**v0.1 measured:** `12 / 12` synthetic secret/PII canaries passed with `0` leaks).
- **Strict experimental hold gate:** Rules lacking multi-repo calibration (`KLY-GIT-003` and 8 bounded single-file language/framework rules) remain `enabled_by_default: false` (`experimental_hold`) until real-world FP calibration is completed.

## Secret safety

Release requirement:

- no full secret value should be required in a finding
- secret scanners must redact matched values in CLI and machine-readable output
- test fixtures must explicitly verify redaction

## CodeGuard performance

Measure at minimum:

- full-scan duration on small, medium, and large fixture repositories
- incremental rescan latency for one-file changes
- peak memory usage
- startup time

Numeric performance budgets (v0.1 measured baseline in [`docs/VALIDATION_AND_FP_REPORT.md`](VALIDATION_AND_FP_REPORT.md) and [`docs/V0_1_RELEASE_READINESS.md`](V0_1_RELEASE_READINESS.md)):

- **Pure-Python static scanners (`dependency-inventory`, `language-rules`):** `< 50 ms` on small repos (20 files; measured `27.565 ms` and `30.319 ms`) and `< 1,500 ms` on medium repos (100 files; measured `20.855 ms` and `1,301.681 ms`).
- **Combined 4-scanner full scan (100-file synthetic Git repo on Windows 11):** `< 5,000 ms` budget (**v0.1 measured:** `2,574.770 ms`, `38.84 files/sec`; `git-ignore-coverage` accounts for ~`2,848 ms` fixed Windows Git subprocess overhead).
- **Incremental `klyvex dev` single-file rescan (600-file synthetic multi-ecosystem repo):** `< 2,000 ms` CI ceiling, typically `< 100 ms` locally (skips unrelated scanners; `MAX_TRACKED_FILES = 50,000`, `MAX_STORED_FINDINGS = 5,000`).
- **Memory & file safety caps:** `256 KiB` max source file size, `5,000` max language-rule files, `2 MiB` max dependency manifest, `4 MiB` max advisory bundle.

## Runtime overhead

Measure at minimum:

- request/event instrumentation overhead
- correlation/rule evaluation overhead
- memory/storage growth under sustained events

PHP and Node budgets should be recorded separately.

Numeric overhead budgets (v0.1 measured baseline across PHP `>= 8.1` and Node.js `>= 20.0.0` in [`docs/VALIDATION_AND_FP_REPORT.md`](VALIDATION_AND_FP_REPORT.md) and [`docs/PHP_NODE_PARITY_REPORT.md`](PHP_NODE_PARITY_REPORT.md)):

- **Mean per-event correlation overhead:** `< 0.50 ms/event` budget (**v0.1 measured PHP CLI 8.2.12 over 2,000 mixed events:** `0.09945 ms/event`, `198.901 ms` total, `10,055.26 events/sec`).
- **Bounded correlation state:** Fail-closed eviction caps enforced identically in both PHP and Node.js runtimes (`max_keys_per_rule = 500`, `max_events_per_bucket = 50`, `max_tracked_sessions = 500`; verified `25` tracked keys, `925` window entries, and `10` tracked sessions after 2,000 events).
- **Cross-runtime parity:** `10 / 10` shared parity scenarios produce identical normalized event shapes, HMAC-SHA256 pseudonymous keys, redaction counts, risk scores/bands, and incident coalescing across PHP and Node.js.
- **Package footprint & runtime dependencies:** `0` third-party runtime dependencies across all 3 packages; total production footprint `729.34 KiB` (`< 1 MiB`) before wheel/tarball compression.

## Explainability

Every released finding/incident must expose:

- rule ID and version
- severity
- confidence
- evidence summary
- remediation direction
- coverage/uncertainty where material

## Local-first operation

Release requirement:

- CodeGuard core works without a Klyvex-managed service
- Runtime core works without a Klyvex-managed service
- AI credentials are not required

## Cross-language consistency

Before Node Runtime release, shared PHP/Node parity scenarios must produce conceptually compatible normalized events, rule results, risk contributions, and incidents.

## Package/distribution health

Measure:

- package size
- dependency count
- dependency audit state
- install time where practical

Raw research datasets and unrelated development artifacts must not ship in runtime packages.

## Release decision

v0.1 is not considered successful solely because it runs. Release readiness requires acceptable detection quality, explainability, privacy behavior, measured overhead, tested boundaries, and documentation.
