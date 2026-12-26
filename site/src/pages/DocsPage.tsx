// SPDX-License-Identifier: MPL-2.0
import React, { useState } from 'react';
import { CodeBlock } from '../components/CodeBlock';

type DocTab = 'quickstart' | 'cli' | 'runtime' | 'privacy' | 'agents';

const TABS: Array<{ id: DocTab; label: string }> = [
  { id: 'quickstart', label: 'Quick Start' },
  { id: 'cli', label: 'CodeGuard CLI' },
  { id: 'runtime', label: 'Shield Runtime (PHP & Node)' },
  { id: 'privacy', label: 'Privacy & Redaction' },
  { id: 'agents', label: 'AI Agents (AGENTS.md)' },
];

export const DocsPage: React.FC = () => {
  const [tab, setTab] = useState<DocTab>('quickstart');

  return (
    <div>
      <section className="page-header">
        <div className="container">
          <div className="eyebrow">
            <span className="dot-blue" />
            <span>DOCUMENTATION HUB · v0.1.0</span>
          </div>
          <h1>Klyvex Security Docs.</h1>
          <p>
            Install CodeGuard CLI for offline static analysis and Shield Runtime for live PHP &amp;
            Node.js incident telemetry. Everything runs locally with zero third-party core
            dependencies.
          </p>
        </div>
      </section>

      <section className="container" style={{ paddingBottom: 48 }}>
        {/* Clean horizontal section tabs — NO sidebar */}
        <div className="docs-nav-bar" role="tablist" aria-label="Documentation sections">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={tab === t.id}
              className={`btn btn-sm ${tab === t.id ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => setTab(t.id)}
            >
              {t.label}
            </button>
          ))}
        </div>

        {tab === 'quickstart' && (
          <div className="doc-section">
            <div>
              <h2 className="section-heading">1. Install CodeGuard CLI (Python 3.10+)</h2>
              <p className="section-sub">
                Runs deterministic Git hygiene, AppSec sink checks, and offline OSV/GHSA dependency
                advisory scanning with zero runtime dependencies.
              </p>
              <CodeBlock
                label="PyPI"
                code={`pip install klyvex-codeguard\nklyvex scan --project . --format text\nklyvex ci --project . --format json`}
              />
            </div>

            <div>
              <h2 className="section-heading">2. Install Shield Runtime (Node.js &amp; PHP 8.1+)</h2>
              <p className="section-sub">
                Add in-process detection for brute-force bursts, SQLi/XSS/path probes, BOLA/IDOR
                enumeration sweeps, and unkeyed payment race bursts.
              </p>
              <div className="grid-2">
                <CodeBlock
                  label="Node.js (npm)"
                  code={`npm install klyvex-security\nnpx klyvex-security selftest --json`}
                />
                <CodeBlock
                  label="PHP 8.1+ (Packagist)"
                  code={`composer require klyvex-studios/klyvex-security\nvendor/bin/klyvex-security selftest --json`}
                />
              </div>
            </div>
          </div>
        )}

        {tab === 'cli' && (
          <div className="doc-section">
            <div>
              <h2 className="section-heading">CodeGuard CLI Commands</h2>
              <p className="section-sub">
                All commands are non-interactive, deterministic, and bounded to 256 KiB per file and
                5,000 files per run (~16.96 MiB peak RAM).
              </p>
              <CodeBlock
                label="Core CLI reference"
                code={`# Full repository scan (text, json, or sarif)\nklyvex scan --project . --format json\n\n# CI policy gate with SARIF 2.1.0 output\nklyvex ci --project . --format sarif > klyvex.sarif\n\n# Pre-commit hook on Git staged files only\nklyvex staged --project . --format text\n\n# Single-pass developer loop\nklyvex dev --once --project . --format json\n\n# Inspect active vs full bundled rule catalog\nklyvex rules --pack active --format json\nklyvex rules --pack all --format json`}
              />
            </div>

            <div>
              <h3 style={{ margin: '0 0 12px', color: '#fff' }}>Deterministic Exit Codes</h3>
              <div className="table-scroll">
                <table className="doc-table">
                  <thead>
                    <tr>
                      <th>Exit Code</th>
                      <th>Meaning</th>
                      <th>Recommended CI Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td><code>0</code></td>
                      <td>Clean scan — zero policy-violating findings</td>
                      <td>Allow merge / deploy</td>
                    </tr>
                    <tr>
                      <td><code>1</code></td>
                      <td>Non-blocking findings reported</td>
                      <td>Annotate PR or review triage</td>
                    </tr>
                    <tr>
                      <td><code>2</code></td>
                      <td>High / Critical policy gate violation</td>
                      <td>Block merge until remediated</td>
                    </tr>
                    <tr>
                      <td><code>3</code></td>
                      <td>Advisory or configuration warning</td>
                      <td>Refresh advisory snapshot or config</td>
                    </tr>
                    <tr>
                      <td><code>4</code></td>
                      <td>Invalid arguments or runtime error</td>
                      <td>Inspect stderr and CLI invocation</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {tab === 'runtime' && (
          <div className="doc-section">
            <div>
              <h2 className="section-heading">Node.js Express Adapter + BOLA / Race Hooks</h2>
              <p className="section-sub">
                Wire HTTP request inspection, salted BOLA enumeration tracking (KLY-RT-006), and
                missing-idempotency mutation burst detection (KLY-RT-007) in under 15 lines.
              </p>
              <CodeBlock
                label="Node.js (ESM)"
                code={`import express from 'express';\nimport { ShieldRuntime, createExpressAdapter } from 'klyvex-security';\n\nconst app = express();\nconst shield = new ShieldRuntime();\n\n// Inspect incoming HTTP requests (KLY-RT-001..005)\napp.use(createExpressAdapter(shield));\n\n// Track cross-record object access (KLY-RT-006: 30 distinct salted IDs / 60s)\napp.get('/api/invoices/:id', (req, res) => {\n  const alert = shield.recordResourceAccess(req.user.id, 'invoice', req.params.id);\n  if (alert?.severity === 'critical') {\n    return res.status(429).json({ error: 'Rate limit exceeded' });\n  }\n  res.json({ ok: true });\n});\n\n// Track unkeyed state mutations (KLY-RT-007: 3 mutations / 10s without Idempotency-Key)\napp.post('/api/payouts', (req, res) => {\n  const alert = shield.recordStateMutation(\n    req.user.id,\n    'POST /api/payouts',\n    req.header('idempotency-key') || null\n  );\n  if (alert?.severity === 'high') {\n    return res.status(409).json({ error: 'Idempotency-Key required' });\n  }\n  res.json({ queued: true });\n});`}
              />
            </div>

            <div>
              <h2 className="section-heading">PHP 8.1+ Shield Runtime Parity</h2>
              <CodeBlock
                label="PHP 8.1+"
                code={`<?php\nuse Klyvex\\Security\\ShieldRuntime;\n\n$shield = new ShieldRuntime();\n\n// Exact parity with Node.js thresholds & salted res_<24hex> hashing\n$bolaAlert = $shield->recordResourceAccess($actorId, 'invoice', $invoiceId);\n$raceAlert = $shield->recordStateMutation($actorId, 'POST /api/payouts', $idempotencyKey);`}
              />
            </div>
          </div>
        )}

        {tab === 'privacy' && (
          <div className="doc-section">
            <div className="card">
              <span className="badge badge-red">Fail-Closed Architecture</span>
              <h3>Zero Secret Echo &amp; Zero Silent Telemetry</h3>
              <p style={{ marginBottom: 14 }}>
                Klyvex is designed under Kerckhoffs&apos;s principle: security relies on audited,
                transparent MPL-2.0 source code rather than hidden client obfuscation.
              </p>
              <ul style={{ margin: 0, paddingLeft: 20, color: 'var(--text-muted)', display: 'grid', gap: 8 }}>
                <li>Every static finding emits <code>value: &quot;&lt;redacted&gt;&quot;</code> and <code>redacted: true</code>.</li>
                <li>Shield Runtime hashes resource identifiers into per-process salted <code>res_&lt;24hex&gt;</code> tokens before storing window state.</li>
                <li>Core scanners perform zero outbound HTTP calls during scans; update checks are explicit CLI commands verified against SHA-256 manifests.</li>
                <li>Proprietary heuristics or team threat feeds (v0.2+) will live strictly behind authenticated server APIs — never bundled as obfuscated client blobs.</li>
              </ul>
            </div>
          </div>
        )}

        {tab === 'agents' && (
          <div className="doc-section">
            <div>
              <h2 className="section-heading">AI Coding Agent Workflow (AGENTS.md)</h2>
              <p className="section-sub">
                The repository includes a root <code>AGENTS.md</code> tailored for Antigravity,
                Codex, Claude Code, and Cursor with strict redaction guardrails and JSON schemas.
              </p>
              <CodeBlock
                label="Non-interactive agent verification commands"
                code={`klyvex ci --project . --format json\nnpx klyvex-security selftest --json\nnpx klyvex-security check-update --json\n\n# Safe issue reporting (never paste .env, tokens, raw IPs, or proprietary code)\ngh issue create --repo Klyvex-Studios/klyvexsecurity --title "bug: ..." --body "..."`}
              />
            </div>
          </div>
        )}
      </section>
    </div>
  );
};
