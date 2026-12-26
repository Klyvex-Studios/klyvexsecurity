# Klyvex Shield Validation Suite Summary

Measured on Windows with the 2026.12.26.1 advisory bundle. This synthetic corpus covers 20 static rules and seven PHP runtime rules. Accuracy on other repositories may differ. Timings depend on machine load.

- **Overall Status:** PASS
- **Rules Evaluated:** 27
- **Cases Evaluated:** 149 (TP=65, FP=0, TN=84, FN=0)
- **Overall Precision / Recall:** 1.0 / 1.0
- **Runtime Validation Status:** passed
- **Secret Leakage Check:** PASS (12 canaries checked, 0 leaks)

## Per-Rule Detection Metrics & Graduation

| Rule ID | Version | Surface | TP | FP | TN | FN | Precision | Recall | Graduation |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `KLY-GIT-001` | `0.1.0` | codeguard | 10 | 0 | 10 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-GIT-002` | `0.1.0` | codeguard | 4 | 0 | 2 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-GIT-003` | `0.1.0-experimental` | codeguard | 3 | 0 | 4 | 0 | 1.0 | 1.0 | `experimental_hold` |
| `KLY-DEP-001` | `0.1.0` | codeguard | 9 | 0 | 8 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-DEP-002` | `0.1.0` | codeguard | 4 | 0 | 3 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-DEP-003` | `0.1.0` | codeguard | 2 | 0 | 3 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-TLS-001` | `0.1.0` | codeguard | 1 | 0 | 1 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-CORS-001` | `0.1.0` | codeguard | 1 | 0 | 1 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-DESER-001` | `0.1.0` | codeguard | 1 | 0 | 1 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-CRYPTO-001` | `0.1.0` | codeguard | 1 | 0 | 1 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-ORM-001` | `0.1.0` | codeguard | 1 | 0 | 1 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-SESSION-001` | `0.1.0` | codeguard | 3 | 0 | 6 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-SESSION-002` | `0.1.0` | codeguard | 2 | 0 | 4 | 0 | 1.0 | 1.0 | `experimental_hold` |
| `KLY-FILE-001` | `0.1.0` | codeguard | 2 | 0 | 4 | 0 | 1.0 | 1.0 | `experimental_hold` |
| `KLY-FILE-002` | `0.1.0` | codeguard | 2 | 0 | 4 | 0 | 1.0 | 1.0 | `experimental_hold` |
| `KLY-SQL-001` | `0.1.0` | codeguard | 2 | 0 | 4 | 0 | 1.0 | 1.0 | `experimental_hold` |
| `KLY-XSS-001` | `0.1.0` | codeguard | 2 | 0 | 4 | 0 | 1.0 | 1.0 | `experimental_hold` |
| `KLY-CSRF-001` | `0.1.0` | codeguard | 2 | 0 | 4 | 0 | 1.0 | 1.0 | `experimental_hold` |
| `KLY-RATE-001` | `0.1.0` | codeguard | 2 | 0 | 4 | 0 | 1.0 | 1.0 | `experimental_hold` |
| `KLY-CODE-001` | `0.1.0` | codeguard | 3 | 0 | 4 | 0 | 1.0 | 1.0 | `experimental_hold` |
| `KLY-RT-001` | `0.1.0` | runtime-php | 1 | 0 | 2 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-RT-002` | `0.1.0` | runtime-php | 1 | 0 | 1 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-RT-003` | `0.1.0` | runtime-php | 1 | 0 | 1 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-RT-004` | `0.1.0` | runtime-php | 1 | 0 | 1 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-RT-005` | `0.1.0` | runtime-php | 2 | 0 | 2 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-RT-006` | `0.1.0` | runtime-php | 1 | 0 | 2 | 0 | 1.0 | 1.0 | `default_on_ready` |
| `KLY-RT-007` | `0.1.0` | runtime-php | 1 | 0 | 2 | 0 | 1.0 | 1.0 | `default_on_ready` |

## Runtime Threshold Tuning & Rule-Version Tracking

| Rule ID | Baseline (ver / thresh / win) | Tuned (ver / thresh / win) | Base Benign->Attack | Tuned Benign->Attack | Verified |
|---|---|---|---|---|---|
| `KLY-RT-001` | `0.1.0` / 5 / 300s | `0.1.1-tuned` / 10 / 300s | 1 -> 1 | 0 -> 1 | PASS |
| `KLY-RT-002` | `0.1.0` / 5 / 300s | `0.1.1-tuned` / 10 / 180s | 1 -> 1 | 0 -> 1 | PASS |
| `KLY-RT-003` | `0.1.0` / 3 / 300s | `0.1.1-tuned` / 4 / 300s | 1 -> 1 | 0 -> 1 | PASS |
| `KLY-RT-004` | `0.1.0` / 10 / 120s | `0.1.1-tuned` / 25 / 120s | 1 -> 1 | 0 -> 1 | PASS |
| `KLY-RT-005` | `0.1.0` / 3 / 300s | `0.1.1-tuned` / 5 / 180s | 1 -> 1 | 0 -> 1 | PASS |
| `KLY-RT-006` | `0.1.0` / 30 / 60s | `0.1.1-tuned` / 60 / 60s | 1 -> 1 | 0 -> 1 | PASS |
| `KLY-RT-007` | `0.1.0` / 3 / 10s | `0.1.1-tuned` / 5 / 10s | 1 -> 1 | 0 -> 1 | PASS |

## CodeGuard Static Scanner Benchmarks

| Profile | Files | Combined (ms) | Throughput (files/s) |
|---|---:|---:|---:|
| `small_repo` | 20 | 5763.004 | 3.47 |
| `medium_repo` | 100 | 5407.727 | 18.49 |

## PHP Shield Runtime Benchmark

- **Events processed:** 2000
- **Elapsed:** 328.351 ms
- **Throughput:** 6091.04 events/sec (0.16418 ms/event)
