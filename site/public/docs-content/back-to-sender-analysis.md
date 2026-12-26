# Passive Back to Sender Defensive Analysis

## Purpose

The Back to Sender analysis layer (`codeguard/back_to_sender.py`) provides **strictly passive, local, deterministic defensive analysis** over normalized Klyvex Shield Runtime telemetry (`specification/event.schema.json`) and incidents (`specification/incident.schema.json`).

Its goal is to help application defenders preserve tamper-evident evidence, understand attack sequences chronologically, group related pseudonymous behavior, derive observable defensive indicators, generate sanitized case reports, and optionally prepare offline regression-replay plans for their own local or staging environments.

## Explicit Security Non-Goals & Defensive Boundaries

Aligned with [SECURITY_BOUNDARIES.md](SECURITY_BOUNDARIES.md) and [THREAT_MODEL.md](THREAT_MODEL.md):

**Allowed by design:**
- Preserve incoming normalized runtime events and incidents with deterministic SHA-256 digests.
- Deep-sanitize and redact accidentally included credentials, cookies, tokens, and raw PII.
- Reconstruct chronological timelines with operational phase labels and elapsed deltas.
- Group related telemetry using pseudonymous correlation keys within bounded windows.
- Derive observable defensive indicators while separating confirmed telemetry from behavioral heuristics.
- Export deterministic, sanitized JSON and Markdown case reports with hardening recommendations for user-owned infrastructure.
- Generate **offline dry-run** synthetic replay plans strictly for explicitly authorized local or staging environments.

**Prohibited by design (explicit non-goals):**
- **No external scanning or probing** of apparent source hosts or unrelated third-party systems.
- **No automatic exploitation, credential attacks, or destructive retaliation** ("hack-back") of any kind.
- **No live network execution**: `codeguard/back_to_sender.py` performs zero network I/O and imports no live-networking or subprocess modules.
- **No real-world attribution**: activity clusters are explicitly labeled as pseudonymous behavioral groupings (`pseudonymous_behavioral_grouping`) and never claim identity attribution to an individual or organization.

## Architecture & Data Flow

```text
Klyvex Runtime Events (event.schema.json)
Klyvex Incidents      (incident.schema.json)
        │
        ▼
preserve_evidence()
  ├─ Strict schema & RFC3339 validation (fail-closed)
  ├─ Lazy bounded record caps (MAX_EVENTS=10,000, MAX_INCIDENTS=1,000)
  ├─ Deep recursive sanitization & redaction (secrets, cookies, JWTs, PEMs, raw IPs/emails, ANSI escapes)
  └─ Deterministic SHA-256 digests (evidence_sha256, bundle_sha256)
        │
        ▼
  EvidenceBundle (verify_evidence_bundle / bundle.verify_integrity)
        ├──► reconstruct_timeline()     ──► tuple[TimelineEntry, ...]
        ├──► group_related_activity()   ──► tuple[ActivityCluster, ...]
        ├──► derive_indicators()        ──► tuple[BehavioralIndicator, ...]
        ├──► build_case_report()        ──► CaseReport
        │       ├─ export_case_report_json()
        │       └─ render_case_report_markdown()
        └──► build_authorized_replay_plan() [opt-in, fail-closed, offline dry-run]
                └─ AuthorizedReplayPlan (network_execution_enabled=False)
```

## 1. Evidence Preservation & Privacy Model

`preserve_evidence(events, incidents=(), *, preserved_at=None, max_events=MAX_EVENTS, max_incidents=MAX_INCIDENTS)` enforces [PRIVACY_MODEL.md](PRIVACY_MODEL.md):

- **Fail-closed schema validation:** Rejects non-iterable inputs, missing required fields, unknown `event_type` values, invalid `status_class`/`outcome`/`confidence`/`band`, non-finite numbers (`NaN`/`Infinity`), and naive or malformed RFC3339 timestamps.
- **Hard memory and record caps:** Consumes iterables lazily and stops immediately at `max_events` (hard max `10_000`) and `max_incidents` (hard max `1_000`), recording `truncated`, `truncated_events`, and `truncated_incidents`.
- **Deep redaction:**
  - Redacts sensitive mapping keys (`password`, `passwd`, `token`, `secret`, `cookie`, `set_cookie`, `authorization`, `api_key`, `private_key`, `credential`, `raw_ip`, `client_ip`, `email`, `request_body`, etc.) across nested `metadata`, `features`, and unexpected top-level keys while preserving Klyvex pseudonymous correlation keys (`source_key`, `account_key`, `session_key`).
  - Redacts inline secret patterns in free-text fields: PEM private keys, `Cookie:`/`Set-Cookie:` header lines, `Bearer`/`Basic`/`Digest` authorization values, JWTs, known API key prefixes (`sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, `xox*`), inline `key=value`/`key: value` secret assignments, raw email addresses, raw IPv4 literals, and validated raw IPv6 literals (without false-positiving on semver `0.1.0` or RFC3339 timestamps).
  - Strips ANSI escape sequences and control characters to mitigate terminal/log injection, enforces `MAX_METADATA_DEPTH = 8`, and bounds string length at `MAX_STRING_LENGTH = 4_096`.
- **Tamper-evident chain of custody:**
  - `evidence_sha256`: SHA-256 of canonical JSON (`sort_keys=True`, compact separators, ASCII, `allow_nan=False`) of the sanitized `events` and `incidents` payload alone.
  - `bundle_sha256`: SHA-256 of canonical JSON of the custody envelope (`schema_version`, `preserved_at`, record counts, truncation flags, `redactions_applied`, and `evidence_sha256`).
  - `verify_evidence_bundle(bundle)` uses constant-time comparison (`hmac.compare_digest`). `build_case_report()` and `build_authorized_replay_plan()` fail closed if integrity verification fails.

## 2. Chronological Timeline Reconstruction

`reconstruct_timeline(bundle)` merges runtime events and incident timeline entries deterministically ordered by `(occurred_at_utc, source_kind_rank, event_ref, incident_ref, original_index)` with exact `elapsed_seconds` (from the first entry), `delta_from_previous_seconds`, `event_ref`, and `incident_ref` traceability.

Operational phase labels:

| Phase Label | Triggering Telemetry |
| --- | --- |
| `reconnaissance_or_malformed` | `request.observed`, `request.malformed` |
| `authentication_pressure` | `auth.login_failure`, `auth.login_success`, `auth.password_reset` |
| `authorization_probing` | `authorization.denied` |
| `session_anomaly` | `session.created`, `session.rotated`, `session.invalidated` |
| `administrative_targeting` | `admin.auth_failure`, `admin.auth_success`, `admin.action` |
| `incident_recorded` | Entries from `incident.timeline` (or fallback `incident.created` when `timeline` is empty) |

## 3. Pseudonymous Related Activity Grouping

`group_related_activity(bundle, *, window_seconds=300)` groups events and incidents into deterministic `ActivityCluster` objects using Union-Find across bounded sliding time windows:

- Strong correlation keys (`source_key`, `account_key`, `session_key`) link events within the same `application_id` and `window_seconds`.
- `route` links events within the same `application_id` and `window_seconds` **only** when the events do not carry conflicting identity keys, preventing distinct users hitting `/login` from being falsely merged.
- Redacted placeholders (`[REDACTED_IP]`, `[REDACTED_EMAIL]`, `[REDACTED]`) are never used as correlation keys.
- Incidents attach to clusters via `evidence_refs` / `timeline[].event_ref` (unlinked incidents form deterministic standalone clusters).
- Every cluster carries `grouping_label = "pseudonymous_behavioral_grouping"` and an explicit non-attribution disclaimer.

## 4. Behavioral Indicator Derivation (Confirmed vs. Heuristic)

`derive_indicators(bundle)` produces deterministic `BehavioralIndicator` records aligned with [CONFIDENCE_MODEL.md](CONFIDENCE_MODEL.md):

| Indicator Type | Basis | Confidence | Description |
| --- | --- | --- | --- |
| `targeted_route` | Confirmed telemetry | `confirmed` | Distinct normalized routes observed |
| `http_method` | Confirmed telemetry | `confirmed` | Distinct HTTP methods observed |
| `status_class` | Confirmed telemetry | `confirmed` | Coarse HTTP status classes (`1xx`–`5xx`) |
| `active_rule_id` | Confirmed telemetry | `confirmed` | Runtime rule IDs (`KLY-RT-*`) referenced by incidents |
| `admin_endpoint_targeting` | Confirmed or Heuristic | `confirmed` / `possible` | Direct `admin.*` events (`confirmed`) or `/admin` route failures (`possible`) |
| `repeated_failure_rate` | Behavioral heuristic | `likely` / `possible` | Elevated failure/denial ratio per pseudonymous `source_key` (`>= 3` failures and `>= 50%` failure rate) |
| `distinct_accounts_per_source` | Behavioral heuristic | `likely` / `possible` | Single `source_key` failing against multiple `account_key`s (credential stuffing / spraying signal) |
| `distinct_sources_per_account` | Behavioral heuristic | `likely` / `possible` | Multiple `source_key`s failing against one `account_key` (distributed targeting signal) |
| `session_anomaly_pattern` | Behavioral heuristic / Incident | `likely` / `possible` | Missing post-auth `session.rotated` within 60s (`KLY-RT-005` parity), repeated `session.invalidated`, or session incident signal |

## 5. Sanitized Case Reports (JSON & Markdown)

`build_case_report(bundle)` produces a tamper-evident `CaseReport` (`report_sha256` verified by `verify_case_report()`), exportable via:

- `export_case_report_json(report)`: deterministic `sort_keys=True` JSON with a defense-in-depth sanitization pass.
- `render_case_report_markdown(report)`: deterministic Markdown with escaped table cells (`|` and newlines) to prevent Markdown/log injection.

Top-level JSON report fields:
- `schema_version`, `case_id`, `generated_at`
- `disclaimer`: `"Defensive passive analysis only; no external scanning, probing, or retaliation performed."`
- `attribution_disclaimer`
- `evidence_sha256`, `bundle_sha256`, `report_sha256`
- `integrity`: custody metadata, record counts, truncation flags, and `redactions_applied`
- `executive_summary`: application IDs, time window, counts, confirmed vs. heuristic indicator counts, observed phases, and highest risk band
- `clusters`, `timeline`, `indicators`
- `recommendations`: prioritized hardening steps (WAF/rate limits, account lockout review, admin network isolation, session rotation fixes, RBAC audit, input validation, internal firewall/WAF denylist review strictly for the user's own infrastructure)
- `coverage_boundaries`: explicit machine-readable declaration of passive analysis boundaries

## 6. Optional Authorized Replay Planner (Strictly Offline Dry-Run)

`build_authorized_replay_plan(bundle, *, attestation, target_base_url, now=None, max_steps=1000)` designs synthetic regression scenarios for testing a user's own local or staging Shield Runtime without ever executing live network calls (`mode = "offline_dry_run"`, `network_execution_enabled = False`).

### Fail-Closed Safety Gates

Every replay plan requires a valid `AuthorizationAttestation(environment_id, owner, scope_allowlist, expires_at, explicit_consent=True)` and fails closed (`PermissionError` or `ValueError`) if **any** gate fails:

1. **Missing or invalid attestation:** `attestation is None` or wrong type -> `PermissionError`.
2. **Explicit boolean consent:** `explicit_consent is not True` (default is `False`; truthy ints/strings are rejected) -> `PermissionError`.
3. **Expiration check:** `expires_at <= now` (UTC RFC3339) -> `PermissionError`.
4. **No wildcards:** Any `*` or `?` in `environment_id`, `scope_allowlist`, or `target_base_url` -> `ValueError`.
5. **Local / private / reserved staging hosts ONLY (offline check, zero DNS):**
   - Allowed IPs: loopback (`127.0.0.0/8`, `::1`) and RFC1918 / IPv6 ULA private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`).
   - Allowed hostnames: `localhost` and strictly local/reserved suffixes (`.localhost`, `.local`, `.localdomain`, `.internal`, `.lan`, `.home.arpa`, `.test`).
   - **Explicitly rejected (`PermissionError`):** all external/public IPs and domains (e.g., `example.com`, `8.8.8.8`, `203.0.113.10`, `localhost.evil.com`), cloud metadata/link-local addresses (`169.254.169.254`, `fe80::1`), unspecified (`0.0.0.0`, `::`), and multicast/reserved addresses.
6. **Exact allowlist match:** `target_base_url` must match an entry in `scope_allowlist` (exact host match, plus exact scheme and port when an origin entry is specified) -> `PermissionError`.
7. **URL hygiene:** Rejects non-`http(s)` schemes, embedded credentials (`user:pass@`), query strings, fragments, backslashes, and path traversal (`..`, `%2e`).
8. **Production key isolation:** Production pseudonymous keys (`source_key`, `account_key`, `session_key`) are deterministically remapped to isolated synthetic keys (`replay_src_001`, `replay_acct_001`, `replay_sess_001`), and query strings on recorded routes are stripped before emitting synthetic `event.schema.json`-compatible replay events.
