# Klyvex Shield Runtime — Node.js

Local-first, deterministic Node.js 20+ runtime implementing the shared Klyvex Shield event, rule, risk, and incident schemas with **zero external runtime dependencies** and exact semantic parity with `runtime/php`.

## Capabilities

- **Event Instrumentation & Normalization** (`ShieldRuntime`, `EventNormalizer`, `FeatureExtractor`):
  - Generic `record(eventType, payload = {})` plus convenience methods for all 12 event types in `specification/event.schema.json`.
  - Strict schema compliance (`additionalProperties: false`, RFC 3339 UTC timestamps, scalar-only `features`, validated `status_class` and `outcome`).
- **Privacy Minimization & Redaction** (`PrivacyRedactor`):
  - Strips prohibited keys (`password`, `api_key`, `authorization`, `cookie`, `session_token`, `private_key`, `request_body`, raw IPs/emails, etc.) and secret-like string values (PEM headers, `Bearer`/`Basic`/`Digest` headers, JWTs, known API token prefixes) from `features` and `metadata`.
  - Strips query strings and URL fragments from `route`.
  - Pseudonymizes `source_key`, `account_key`, and `session_key` using domain-separated keyed HMAC-SHA256 (`src_<24hex>`, `acct_<24hex>`, `sess_<24hex>`) via built-in `node:crypto`, producing **byte-for-byte identical pseudonymous keys** to `runtime/php` for any shared `hmac_key` and raw input.
- **Deterministic Local Rules** (`RuleLoader`, `rules/default_rules.json`):
  - Fail-closed rule validation against `specification/rule.schema.json` and safe threshold/window bounds.
  - Built-in rules:
    - `KLY-RT-001` — Repeated authentication failures (`auth.login_failure`)
    - `KLY-RT-002` — Repeated authorization denials (`authorization.denied`)
    - `KLY-RT-003` — Administrative authentication failure burst (`admin.auth_failure`)
    - `KLY-RT-004` — Malformed request burst (`request.malformed`)
    - `KLY-RT-005` — Session lifecycle anomaly (missing session rotation after auth or rapid invalidation burst)
    - `KLY-RT-006` — BOLA / IDOR distinct-resource enumeration burst (`request.observed` `2xx` across 30+ distinct `resource_key`s)
    - `KLY-RT-007` — Concurrent state-mutation burst missing `Idempotency-Key` on payment/checkout/transfer routes
- **Bounded Correlation, Scoring & Incidents** (`CorrelationEngine`, `RiskScorer`, `IncidentManager`):
  - Sliding time windows with strict per-rule key caps (`max_keys_per_rule`), per-bucket event caps (`max_events_per_bucket`), and tracked session LRU eviction (`max_tracked_sessions`).
  - Deterministic risk summaries matching `specification/risk.schema.json` without double-counting duplicate rules or evidence.
  - Coalesced incident creation/updates and status transitions matching `specification/incident.schema.json`.
- **Local Storage Adapters** (`InMemoryStorageAdapter`, `JsonFileStorageAdapter`):
  - Bounded local retention for events and incidents.
  - `JsonFileStorageAdapter` uses atomic exclusive temp-file (`wx`) + `fsync` + `rename` writes and fails closed on symlinks, path traversal, or corrupted JSON.
- **Optional Express / HTTP Middleware Adapter** (`createExpressAdapter`):
  - Zero-dependency middleware helper for Express or standard `node:http` handlers that observes response status codes without ever reading request bodies, cookies, authorization headers, or query parameters.

## Installation & Built-in Updates

```bash
npm install klyvex-security

# Verify runtime & privacy redaction
npx klyvex-security selftest

# Check the HTTPS update manifest (override via KLYVEX_UPDATE_ENDPOINT)
npx klyvex-security check-update

# Dry-run or apply upgrade cleanly via npm
npx klyvex-security update
npx klyvex-security update --apply
```

## Quick Usage

```js
const crypto = require('node:crypto');
const path = require('node:path');
const {
  ShieldRuntime,
  JsonFileStorageAdapter,
  createExpressAdapter,
  UpdateClient,
} = require('klyvex-security');

const runtime = new ShieldRuntime({
  application_id: 'my_node_app',
  hmac_key: process.env.KLYVEX_HMAC_KEY || crypto.randomBytes(32),
  storage: new JsonFileStorageAdapter(path.join(__dirname, 'var', 'klyvex-shield.json')),
});

const result = runtime.recordLoginFailure({
  source: req.ip,
  account: submittedUsername, // immediately HMAC-pseudonymized; never stored raw
  route: '/login',
  method: 'POST',
  status_code: 401,
});

if (result.incident !== null) {
  // Handle deterministic incident record conforming to specification/incident.schema.json
}

// Optional Express middleware (Express is NOT required as a dependency):
// app.use(createExpressAdapter(runtime, { getAccount: (req) => req.user?.id ?? null }));
```

## Running Tests

```powershell
# Pure Node.js unit test suite (zero external dependencies)
Push-Location runtime/node; npm test; Pop-Location

# Cross-language PHP <-> Node.js parity & JSON Schema verification
python -B -m unittest tests/test_node_php_parity.py -v
```

## Coverage Boundaries

- Deterministic application-level instrumentation only; does not inspect raw network packets, reverse-proxy logs, or upstream WAF state.
- Passive/defensive observability only; never performs retaliatory or offensive actions.
- Confidence levels (`possible`, `likely`) reflect observable application-layer evidence; shared NAT gateways or broken API clients can contribute to threshold matches and should be reviewed using the pseudonymous timeline.
- See `docs/PHP_NODE_PARITY_REPORT.md` for verified cross-runtime equivalence results and intentional platform notes.
