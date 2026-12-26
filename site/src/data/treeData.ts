// SPDX-License-Identifier: MPL-2.0

export type TreeAccent = 'white' | 'blue' | 'red' | 'muted';
export type TreeTrack = 'all' | 'codeguard' | 'runtime';

export interface TreeNodeSpec {
  id: string;
  parentId: string | null;
  level: 0 | 1 | 2 | 3;
  stage: 1 | 2 | 3 | 4;
  track: 'core' | 'codeguard' | 'runtime' | 'future';
  title: string;
  subtitle: string;
  badge: string;
  accent: TreeAccent;
  dashed?: boolean;
  summary: string;
  guarantees: string[];
  codeLabel: string;
  codeSnippet: string;
  jsonPreview: string;
}

export const TREE_NODES: TreeNodeSpec[] = [
  {
    id: 'root',
    parentId: null,
    level: 0,
    stage: 1,
    track: 'core',
    title: 'Web App & Git Repo',
    subtitle: 'PHP · Node.js · Python',
    badge: 'INPUT',
    accent: 'white',
    summary:
      'Every scan starts locally against your repository working tree, Git index, lockfiles, and runtime HTTP/middleware events. Zero source code leaves your machine.',
    guarantees: [
      '0 third-party runtime dependencies across Python, Node.js, and PHP',
      'Bounded file inspection (256 KiB/file, 5,000 files max)',
      'Measured 16.96 MiB peak scan RAM on full repository runs',
    ],
    codeLabel: 'Install Klyvex v0.1.0',
    codeSnippet:
      'pip install klyvex-codeguard\nnpm install klyvex-security\ncomposer require klyvex-studios/klyvex-security',
    jsonPreview: JSON.stringify(
      {
        schema_version: '1.0.0',
        mode: 'local-first',
        network_egress: false,
        redaction: 'fail-closed',
      },
      null,
      2
    ),
  },
  {
    id: 'codeguard',
    parentId: 'root',
    level: 1,
    stage: 2,
    track: 'codeguard',
    title: 'CodeGuard CLI',
    subtitle: 'klyvex scan · ci · staged',
    badge: 'STATIC',
    accent: 'blue',
    summary:
      'Deterministic offline static analyzer for pre-commit hooks, developer terminals, and CI pipelines. Runs 10 active core & AppSec sink rules with zero external network calls.',
    guarantees: [
      'Pure Python stdlib — zero pip transitive bloat',
      'Supports text, JSON, and SARIF 2.1.0 outputs',
      'Strict deterministic finding IDs for CI diffing',
    ],
    codeLabel: 'Run CodeGuard CLI',
    codeSnippet: 'klyvex scan --project . --format json\nklyvex ci --project . --format sarif',
    jsonPreview: JSON.stringify(
      {
        tool: 'klyvex-codeguard',
        version: '0.1.0',
        active_rules: 10,
        catalog_rules: 57,
        peak_ram_mib: 16.96,
      },
      null,
      2
    ),
  },
  {
    id: 'runtime',
    parentId: 'root',
    level: 1,
    stage: 2,
    track: 'runtime',
    title: 'Shield Runtime',
    subtitle: 'PHP 8.1+ & Node.js Parity',
    badge: 'LIVE',
    accent: 'red',
    summary:
      'Zero-dependency in-process defensive middleware that catches attacks static analyzers cannot see: BOLA/IDOR enumeration sweeps, missing-idempotency race bursts, and active HTTP probes.',
    guarantees: [
      'Exact behavioral parity verified between PHP and Node.js runtimes',
      'Fail-closed salted resource hashing (res_<24hex>) — never stores raw IDs',
      'Built-in selftest & signed manifest update verifier',
    ],
    codeLabel: 'Verify Shield Runtime',
    codeSnippet: 'npx klyvex-security selftest --json\nvendor/bin/klyvex-security selftest --json',
    jsonPreview: JSON.stringify(
      {
        ok: true,
        runtime_version: '0.1.0',
        redaction_verified: true,
        detectors: ['KLY-RT-001', 'KLY-RT-006', 'KLY-RT-007'],
      },
      null,
      2
    ),
  },
  {
    id: 'ai-triage',
    parentId: 'root',
    level: 1,
    stage: 2,
    track: 'future',
    title: 'AI Triage Layer',
    subtitle: 'Optional BYOK / Server API',
    badge: 'SOON',
    accent: 'muted',
    dashed: true,
    summary:
      'Planned v0.2 opt-in workflow where teams may attach their own model API key (BYOK) or authenticated Klyvex cloud checks to analyze multi-file taint and business logic using strictly redacted findings.',
    guarantees: [
      'Never required for deterministic core scanning',
      'Always opt-in — zero silent telemetry or code upload',
      'Inspects redacted metadata only unless explicitly approved',
    ],
    codeLabel: 'Check AI Status',
    codeSnippet: 'klyvex ai status --json',
    jsonPreview: JSON.stringify(
      {
        status: 'coming_soon',
        deterministic_core_required: false,
        planned_modes: ['byok', 'authenticated-api'],
      },
      null,
      2
    ),
  },
  {
    id: 'git-hygiene',
    parentId: 'codeguard',
    level: 2,
    stage: 3,
    track: 'codeguard',
    title: 'Git Hygiene',
    subtitle: 'KLY-GIT-001 · KLY-GIT-002',
    badge: 'ACTIVE',
    accent: 'blue',
    summary:
      'Inspects the Git index directly via bounded index reading to catch tracked .env files, private keys (.pem/.key/.p12), database dumps, and missing .gitignore rules before push.',
    guarantees: [
      'Bounded Git index reader prevents memory exhaustion on huge repos',
      'Skips safe templates (.env.example, .env.sample)',
      'Never prints raw secret contents into terminal or CI logs',
    ],
    codeLabel: 'Pre-commit Staged Check',
    codeSnippet: 'klyvex staged --project . --format json',
    jsonPreview: JSON.stringify(
      {
        rule_id: 'KLY-GIT-001',
        severity: 'high',
        location: { path: '.env.production', line: 1 },
        evidence: [{ value: '<redacted>', redacted: true }],
      },
      null,
      2
    ),
  },
  {
    id: 'appsec-sinks',
    parentId: 'codeguard',
    level: 2,
    stage: 3,
    track: 'codeguard',
    title: 'AppSec Sinks',
    subtitle: 'TLS · CORS · DESER · CRYPTO · ORM',
    badge: '5 RULES',
    accent: 'blue',
    summary:
      'Comment-stripping static sink detector distilled from OWASP ASVS 5.0 and real-world breach postmortems across PHP, JavaScript/TypeScript, and Python.',
    guarantees: [
      'Strips block/line comments while preserving exact line numbers',
      'Catches disabled TLS verification, wildcard+creds CORS, unsafe deserialization, weak PRNG/hashes, and raw ORM interpolation',
      'Skips test/fixture paths automatically to keep false positives near zero',
    ],
    codeLabel: 'List Active AppSec Rules',
    codeSnippet: 'klyvex rules --pack active --format json',
    jsonPreview: JSON.stringify(
      {
        rule_id: 'KLY-DESER-001',
        severity: 'critical',
        confidence: 'confirmed',
        category: 'deserialization',
        evidence: [{ type: 'static-sink', value: '<redacted>', redacted: true }],
      },
      null,
      2
    ),
  },
  {
    id: 'advisory-index',
    parentId: 'codeguard',
    level: 2,
    stage: 3,
    track: 'codeguard',
    title: 'Offline Advisories',
    subtitle: 'KLY-DEP-001..003 · 180d TTL',
    badge: 'OFFLINE',
    accent: 'blue',
    summary:
      'Matches lockfile versions against a bundled CC-BY-4.0 OSV/GHSA advisory snapshot (2026.12.26.1) with cryptographic freshness checks and zero outbound lookups during CI.',
    guarantees: [
      'Works 100% air-gapped in restricted CI runners',
      'Fail-safe TTL disclosure (KLY-DEP-002) warns if snapshot ages out',
      'Discloses unsupported lockfile ecosystems cleanly (KLY-DEP-003)',
    ],
    codeLabel: 'Check Advisory Bundle Manifest',
    codeSnippet: 'npx klyvex-security check-update --json',
    jsonPreview: JSON.stringify(
      {
        rule_id: 'KLY-DEP-001',
        snapshot: '2026.12.26.1',
        ttl_days: 180,
        offline_verified: true,
      },
      null,
      2
    ),
  },
  {
    id: 'rt-probes',
    parentId: 'runtime',
    level: 2,
    stage: 3,
    track: 'runtime',
    title: 'HTTP Probe Guard',
    subtitle: 'KLY-RT-001..005 Middleware',
    badge: 'ACTIVE',
    accent: 'red',
    summary:
      'Sliding-window request inspection for authentication brute-force bursts, recon scanners, SQL injection probes, XSS payloads, and dot-dot-slash path traversal attempts.',
    guarantees: [
      'Bounded O(1) memory ring-windows with automatic eviction',
      'Zero external Redis requirement for single-node protection',
      'Attaches directly to Express or PHP front-controllers',
    ],
    codeLabel: 'Attach Node.js Express Middleware',
    codeSnippet:
      "import { ShieldRuntime, createExpressAdapter } from 'klyvex-security';\nconst shield = new ShieldRuntime();\napp.use(createExpressAdapter(shield));",
    jsonPreview: JSON.stringify(
      {
        rule_id: 'KLY-RT-003',
        severity: 'critical',
        score: 50,
        route: '/api/v1/orders',
        redacted: true,
      },
      null,
      2
    ),
  },
  {
    id: 'rt-bola',
    parentId: 'runtime',
    level: 2,
    stage: 3,
    track: 'runtime',
    title: 'BOLA / IDOR Sweep',
    subtitle: 'KLY-RT-006 · 30 IDs / 60s',
    badge: 'CRITICAL',
    accent: 'red',
    summary:
      'Detects sequential cross-customer object enumeration (the root cause behind major API & passport/portal leaks) by counting distinct salted resource hashes per actor.',
    guarantees: [
      'Hashes resource IDs with per-process salt (res_<24hex>) before storing',
      'Fires CRITICAL score 60 when one actor touches 30+ distinct records in 60s',
      'Identical thresholds and output schema in PHP and Node.js',
    ],
    codeLabel: 'Track Object Access (Node / PHP)',
    codeSnippet:
      "shield.recordResourceAccess(actorId, 'invoice', req.params.id);\n// PHP: $shield->recordResourceAccess($actorId, 'invoice', $id);",
    jsonPreview: JSON.stringify(
      {
        rule_id: 'KLY-RT-006',
        severity: 'critical',
        score: 60,
        distinct_resources: 30,
        sample_hash: 'res_9f4b21c8e7a03d14b8e21a09',
        redacted: true,
      },
      null,
      2
    ),
  },
  {
    id: 'rt-race',
    parentId: 'runtime',
    level: 2,
    stage: 3,
    track: 'runtime',
    title: 'Race Burst Guard',
    subtitle: 'KLY-RT-007 · 3 Mutations / 10s',
    badge: 'HIGH',
    accent: 'red',
    summary:
      'Flags concurrent wallet, transfer, coupon, or payout mutations that arrive without a valid Idempotency-Key header within a tight 10-second burst window.',
    guarantees: [
      'Catches double-spend and TOCTOU payment race attempts in real time',
      'Tracks actor + route tuple without logging amounts or card/account PII',
      'Pairs cleanly with DB-level UNIQUE idempotency constraints',
    ],
    codeLabel: 'Track State Mutations (Node / PHP)',
    codeSnippet:
      "shield.recordStateMutation(actorId, 'POST /payout', req.headers['idempotency-key']);",
    jsonPreview: JSON.stringify(
      {
        rule_id: 'KLY-RT-007',
        severity: 'high',
        score: 40,
        burst_count: 3,
        idempotency_key_present: false,
      },
      null,
      2
    ),
  },
  {
    id: 'out-sarif',
    parentId: 'appsec-sinks',
    level: 3,
    stage: 4,
    track: 'codeguard',
    title: 'JSON & SARIF 2.1.0',
    subtitle: 'Fail-Closed <redacted> Output',
    badge: 'OUTPUT',
    accent: 'blue',
    summary:
      'All findings emit schema-validated JSON or GitHub Code Scanning SARIF with deterministic IDs, exact line locations, remediation guidance, and mandatory secret redaction.',
    guarantees: [
      'Validated against shared JSON schemas on every CI run',
      'Directly ingestible by GitHub Security tab and AI coding agents',
      'Zero raw token/password echoing',
    ],
    codeLabel: 'Export SARIF for GitHub Security',
    codeSnippet: 'klyvex ci --project . --format sarif > klyvex-results.sarif',
    jsonPreview: JSON.stringify(
      {
        exit_codes: { '0': 'clean', '1': 'findings', '2': 'critical_block', '4': 'error' },
        schema: 'sarif-2.1.0',
        redacted: true,
      },
      null,
      2
    ),
  },
  {
    id: 'out-ci-gate',
    parentId: 'git-hygiene',
    level: 3,
    stage: 4,
    track: 'codeguard',
    title: 'Deterministic CI Gate',
    subtitle: 'Exit Codes 0 · 1 · 2 · 4',
    badge: 'GATE',
    accent: 'white',
    summary:
      'Predictable non-interactive exit codes let developers, CI runners, and AI agents enforce security gates without flaky cloud timeouts.',
    guarantees: [
      '0 = clean, 1 = warnings/findings, 2 = high/critical policy block',
      'Sub-second feedback on typical web repositories',
      'Compatible with GitHub Actions, GitLab CI, and local pre-commit',
    ],
    codeLabel: 'CI Enforcement Command',
    codeSnippet: 'klyvex ci --project . --format json',
    jsonPreview: JSON.stringify(
      {
        status: 'pass',
        exit_code: 0,
        findings_count: 0,
        duration_ms: 42,
      },
      null,
      2
    ),
  },
  {
    id: 'out-telemetry',
    parentId: 'rt-bola',
    level: 3,
    stage: 4,
    track: 'runtime',
    title: 'Redacted Incident Feed',
    subtitle: 'Salted Hashes · Zero Raw PII',
    badge: 'ALERT',
    accent: 'red',
    summary:
      'Every Shield Runtime alert is emitted as structured JSON containing risk score, rule ID, and salted resource/actor fingerprints so incident responders get clarity without leaking customer data into logs.',
    guarantees: [
      'Never writes passwords, cookies, bearer tokens, or raw PII',
      'Plug into SIEM webhooks, Slack alerts, or auto-throttle hooks',
      'Consistent incident envelope across PHP and Node.js services',
    ],
    codeLabel: 'Inspect Runtime Alert Envelope',
    codeSnippet: 'const alert = shield.evaluate(event);\nif (alert.score >= 60) notifySecOps(alert);',
    jsonPreview: JSON.stringify(
      {
        incident_id: 'inc_4a92f01d8c3e',
        severity: 'critical',
        score: 60,
        action_recommended: 'throttle_actor',
        raw_pii_stripped: true,
      },
      null,
      2
    ),
  },
];
