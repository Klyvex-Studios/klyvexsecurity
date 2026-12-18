# Klyvex Shield Runtime — PHP

Local-first, deterministic PHP 8.1+ runtime MVP implementing the shared Klyvex Shield event, rule, risk, and incident schemas with zero external runtime dependencies.

## Capabilities

- **Event Instrumentation & Normalization** (`Klyvex\Shield\ShieldRuntime`, `Klyvex\Shield\EventNormalizer`):
  - Generic `record(string $eventType, array $payload = [])` plus convenience methods for all 12 event types in `specification/event.schema.json`.
  - Strict schema compliance (`additionalProperties: false`, RFC 3339 UTC timestamps, scalar-only `features`, validated `status_class` and `outcome`).
- **Privacy Minimization & Redaction** (`Klyvex\Shield\PrivacyRedactor`):
  - Strips prohibited keys (`password`, `api_key`, `authorization`, `cookie`, `session_token`, `private_key`, `request_body`, raw IPs/emails, etc.) and secret-like string values (PEM headers, `Bearer`/`Basic` headers, JWTs, known API token prefixes) from `features` and `metadata`.
  - Strips query strings and URL fragments from `route`.
  - Pseudonymizes `source_key`, `account_key`, and `session_key` using domain-separated keyed HMAC-SHA256 (`src_<24hex>`, `acct_<24hex>`, `sess_<24hex>`).
- **Deterministic Local Rules** (`Klyvex\Shield\RuleLoader`, `rules/default_rules.json`):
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
  - `JsonFileStorageAdapter` uses atomic temp-file + rename writes and fails closed on symlinks, path traversal, or corrupted JSON.

## Installation & Built-in Updates

```bash
composer require klyvex-studios/klyvex-security

# Verify runtime & privacy redaction
vendor/bin/klyvex-security selftest

# Check the HTTPS update manifest (override via KLYVEX_UPDATE_ENDPOINT)
vendor/bin/klyvex-security check-update

# Dry-run or apply upgrade cleanly via Composer
vendor/bin/klyvex-security update
vendor/bin/klyvex-security update --apply
```

## Quick Usage

```php
<?php
require_once __DIR__ . '/vendor/autoload.php'; // or __DIR__ . '/runtime/php/autoload.php'

use Klyvex\Shield\ShieldRuntime;
use Klyvex\Shield\Storage\JsonFileStorageAdapter;
use Klyvex\Shield\UpdateClient;

$runtime = new ShieldRuntime([
    'application_id' => 'my_php_app',
    'hmac_key' => getenv('KLYVEX_HMAC_KEY') ?: random_bytes(32),
    'storage' => new JsonFileStorageAdapter(__DIR__ . '/var/klyvex-shield.json'),
]);

$result = $runtime->recordLoginFailure([
    'source' => $_SERVER['REMOTE_ADDR'] ?? null,
    'account' => $submittedUsername, // immediately HMAC-pseudonymized; never stored raw
    'route' => '/login',
    'method' => 'POST',
    'status_code' => 401,
]);

if ($result['incident'] !== null) {
    // Handle deterministic incident record conforming to specification/incident.schema.json
}
```

## Running Tests

```powershell
# Pure-PHP test suite (zero external dependencies)
php runtime/php/tests/run_tests.php

# Cross-language Python + JSON schema verification
python -B -m unittest tests/test_php_runtime.py -v
```

## Coverage Boundaries

- Deterministic application-level instrumentation only; does not inspect raw network packets, reverse-proxy logs, or upstream WAF state.
- Passive/defensive observability only; never performs retaliatory or offensive actions.
- Confidence levels (`possible`, `likely`) reflect observable application-layer evidence; shared NAT gateways or broken API clients can contribute to threshold matches and should be reviewed using the pseudonymous timeline.
