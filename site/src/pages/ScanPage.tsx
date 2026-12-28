// SPDX-License-Identifier: MPL-2.0
import React, { useState } from 'react';
import {
  runPublicGitHubScan,
  type FindingSeverity,
  type RepoScanSummary,
} from '../lib/githubScanner';
import { CodeBlock } from '../components/CodeBlock';

type ScanMode = 'github' | 'website';

const SAMPLE_REPOS = [
  'Klyvex-Studios/klyvexsecurity',
  'expressjs/express',
  'laravel/laravel',
];

export const ScanPage: React.FC = () => {
  const [mode, setMode] = useState<ScanMode>('github');
  const [input, setInput] = useState<string>('https://github.com/Klyvex-Studios/klyvexsecurity');
  const [running, setRunning] = useState<boolean>(false);
  const [logs, setLogs] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<RepoScanSummary | null>(null);
  const [sevFilter, setSevFilter] = useState<'all' | FindingSeverity>('all');

  const handleScan = async (target?: string) => {
    const repoStr = (target ?? input).trim();
    if (!repoStr) return;
    if (target) setInput(target);

    setRunning(true);
    setError(null);
    setResult(null);
    setSevFilter('all');
    setLogs(['Initializing deterministic browser scan...']);

    try {
      const summary = await runPublicGitHubScan(repoStr, (step) => {
        setLogs((prev) => [...prev, step]);
      });
      setResult(summary);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unexpected error during scan.');
    } finally {
      setRunning(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void handleScan();
  };

  const handleDownloadJson = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `klyvex-webscan-${result.owner}-${result.repo}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const filteredFindings = result
    ? result.findings.filter((f) => sevFilter === 'all' || f.severity === sevFilter)
    : [];

  const counts = result
    ? {
        critical: result.findings.filter((f) => f.severity === 'critical').length,
        high: result.findings.filter((f) => f.severity === 'high').length,
        mediumLow: result.findings.filter((f) => f.severity === 'medium' || f.severity === 'low').length,
      }
    : { critical: 0, high: 0, mediumLow: 0 };

  return (
    <div>
      <section className="page-header">
        <div className="container">
          <div className="eyebrow">
            <span className="dot-red" />
            <span>CLIENT-SIDE PUBLIC REPOSITORY SCANNER</span>
          </div>
          <h1>Instant GitHub Quick-Scan.</h1>
          <p>
            Enter any public GitHub repository URL to run a bounded browser-side Klyvex CodeGuard
            inspection for tracked secrets, missing .gitignore policies, manifests, and high-signal
            AppSec sinks — with zero server upload and fail-closed redaction.
          </p>
        </div>
      </section>

      <section className="section">
        <div className="container">
          {/* Mode Switcher */}
          <div className="mode-tabs" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'github'}
              className={`mode-tab${mode === 'github' ? ' active' : ''}`}
              onClick={() => setMode('github')}
            >
              Public GitHub Repo
              <span className="badge badge-blue">Live</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'website'}
              className={`mode-tab${mode === 'website' ? ' active' : ''}`}
              onClick={() => setMode('website')}
            >
              Live Website Passive Audit
              <span className="badge">v0.2 Soon</span>
            </button>
          </div>

          {mode === 'website' ? (
            <div className="card" style={{ maxWidth: 820 }}>
              <span className="badge badge-blue">Coming in v0.2</span>
              <h3>Passive Website TLS, Cookie &amp; Header Audit</h3>
              <p style={{ marginBottom: 18 }}>
                Browsers block cross-origin header/TLS inspection via CORS, and unauthenticated
                active probing against third-party URLs creates SSRF and authorization abuse risks.
                In v0.2, Klyvex will offer a domain-verified passive HTTP header &amp; TLS audit
                gateway behind strict egress/IP allowlists.
              </p>
              <CodeBlock
                label="Protect your running PHP or Node.js app today with Shield Runtime"
                code={`npm install klyvex-security\nnpx klyvex-security selftest --json\n\n# Or PHP 8.1+\ncomposer require klyvex-studios/klyvex-security`}
              />
            </div>
          ) : (
            <div>
              <form className="scan-form" onSubmit={handleSubmit}>
                <input
                  id="github-repo-url"
                  name="repoUrl"
                  type="text"
                  className="text-input"
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder="https://github.com/owner/repo or owner/repo"
                  aria-label="Public GitHub repository URL"
                  disabled={running}
                />
                <button type="submit" className="btn btn-primary" disabled={running}>
                  {running ? 'Scanning...' : 'Run Quick-Scan'}
                </button>
              </form>

              <div className="chip-row">
                <span style={{ fontSize: '0.82rem', color: 'var(--text-dim)' }}>Try a sample:</span>
                {SAMPLE_REPOS.map((repo) => (
                  <button
                    key={repo}
                    type="button"
                    className="chip"
                    disabled={running}
                    onClick={() => void handleScan(repo)}
                  >
                    {repo}
                  </button>
                ))}
              </div>

              {/* Progress console */}
              {logs.length > 0 && (
                <div className="progress-log">
                  {logs.map((line, i) => (
                    <div
                      key={`${line}-${i}`}
                      style={{
                        color: i === logs.length - 1 ? 'var(--text)' : 'var(--text-muted)',
                        marginBottom: i === logs.length - 1 ? 0 : 4,
                      }}
                    >
                      <span style={{ color: 'var(--blue)', marginRight: 8 }}>[{i + 1}]</span>
                      {line}
                    </div>
                  ))}
                </div>
              )}

              {/* Error banner */}
              {error && (
                <div
                  className="card"
                  style={{
                    marginTop: 20,
                    borderColor: 'rgba(239, 68, 68, 0.5)',
                    background: 'rgba(239, 68, 68, 0.08)',
                  }}
                >
                  <strong style={{ color: 'var(--red-text)' }}>Scan could not complete:</strong>
                  <p style={{ marginTop: 6, color: 'var(--text)' }}>{error}</p>
                </div>
              )}

              {/* Results */}
              {result && (
                <div style={{ marginTop: 28 }}>
                  <div
                    className="card"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexWrap: 'wrap',
                      gap: 16,
                      marginBottom: 20,
                    }}
                  >
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                        <h2 style={{ margin: 0, fontSize: '1.35rem', color: 'var(--text)' }}>
                          {result.owner}/{result.repo}
                        </h2>
                        <span className="badge">{result.branch}</span>
                        <span className="badge badge-blue">{result.language}</span>
                      </div>
                      <p style={{ margin: '6px 0 0', color: 'var(--text-muted)' }}>
                        {result.description}
                      </p>
                    </div>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={handleDownloadJson}
                    >
                      Download Sanitized JSON
                    </button>
                  </div>

                  {/* Summary metrics */}
                  <div className="stats-strip" style={{ margin: '0 0 24px' }}>
                    <div className="stat-cell">
                      <div className={`stat-value${counts.critical > 0 ? ' is-red' : ''}`}>
                        {counts.critical}
                      </div>
                      <div className="stat-label">Critical Findings</div>
                    </div>
                    <div className="stat-cell">
                      <div className={`stat-value${counts.high > 0 ? ' is-red' : ''}`}>
                        {counts.high}
                      </div>
                      <div className="stat-label">High Findings</div>
                    </div>
                    <div className="stat-cell">
                      <div className="stat-value is-blue">{counts.mediumLow}</div>
                      <div className="stat-label">Medium / Low Findings</div>
                    </div>
                    <div className="stat-cell">
                      <div className="stat-value">
                        {result.sourceFilesInspected}/{result.totalTreeEntries}
                      </div>
                      <div className="stat-label">Bounded Sources / Total Files</div>
                    </div>
                  </div>

                  {/* Manifests detected */}
                  {result.manifestsDetected.length > 0 && (
                    <div className="card" style={{ marginBottom: 22 }}>
                      <div style={{ fontSize: '0.86rem', color: 'var(--text-muted)', marginBottom: 10 }}>
                        Detected dependency manifests (run local CLI for offline OSV/GHSA CVE matching):
                      </div>
                      <div className="chip-row" style={{ marginTop: 0 }}>
                        {result.manifestsDetected.map((m) => (
                          <span key={m} className="badge">
                            {m}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Severity filter */}
                  {result.findings.length > 0 && (
                    <div className="chip-row" style={{ marginBottom: 16 }}>
                      {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
                        <button
                          key={sev}
                          type="button"
                          className={`chip${sevFilter === sev ? ' active' : ''}`}
                          onClick={() => setSevFilter(sev)}
                        >
                          {sev.toUpperCase()}
                        </button>
                      ))}
                    </div>
                  )}

                  {/* Findings list */}
                  {filteredFindings.length === 0 ? (
                    <div
                      className="card"
                      style={{
                        borderColor: 'rgba(59, 130, 246, 0.45)',
                        background: 'rgba(59, 130, 246, 0.06)',
                      }}
                    >
                      <span className="badge badge-blue">PASS · 0 FINDINGS</span>
                      <h3 style={{ marginTop: 12 }}>No high-signal issues found in bounded browser pass.</h3>
                      <p>
                        No tracked secret artifacts, missing .gitignore policies, or matched AppSec
                        sinks were found across the inspected files. Run the local CLI for full
                        unbounded repo scanning and offline OSV/GHSA dependency CVE checks.
                      </p>
                    </div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                      {filteredFindings.map((f) => (
                        <div key={f.id} className={`finding-card sev-${f.severity}`}>
                          <div
                            style={{
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              flexWrap: 'wrap',
                              gap: 10,
                              marginBottom: 8,
                            }}
                          >
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                              <span
                                className={`badge ${
                                  f.severity === 'critical' || f.severity === 'high'
                                    ? 'badge-red'
                                    : 'badge-blue'
                                }`}
                              >
                                {f.severity}
                              </span>
                              <span className="badge">{f.ruleId}</span>
                              <span className="badge">evidence: &lt;redacted&gt;</span>
                            </div>
                            <a
                              href={f.blobUrl}
                              target="_blank"
                              rel="noopener noreferrer"
                              style={{
                                fontFamily: 'var(--font-mono)',
                                fontSize: '0.82rem',
                                color: 'var(--blue-text)',
                              }}
                            >
                              {f.path}:{f.line} ↗
                            </a>
                          </div>
                          <h3 style={{ margin: '0 0 6px', fontSize: '1.04rem', color: 'var(--text)' }}>
                            {f.title}
                          </h3>
                          <p style={{ margin: '0 0 8px', color: 'var(--text-muted)', fontSize: '0.9rem' }}>
                            {f.summary}
                          </p>
                          <div style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
                            <strong style={{ color: 'var(--text)' }}>Remediation: </strong>
                            {f.remediation}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Local full scan CTA */}
                  <div style={{ marginTop: 28 }}>
                    <CodeBlock
                      label="Run full unlimited offline scan + dependency CVE matching locally"
                      code={`pip install klyvex-codeguard\ngit clone https://github.com/${result.owner}/${result.repo}.git\ncd ${result.repo}\nklyvex scan --project . --format json`}
                    />
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
