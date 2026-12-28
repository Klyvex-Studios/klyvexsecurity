// SPDX-License-Identifier: MPL-2.0
import React, { useMemo, useState } from 'react';
import { KLYVEX_RULES, type KlyvexRule } from '../data/rulesData';

type PackFilter = 'all' | 'active' | 'runtime' | 'asvs' | 'modules';

export const RulesPage: React.FC = () => {
  const [query, setQuery] = useState('');
  const [packFilter, setPackFilter] = useState<PackFilter>('all');
  const [sevFilter, setSevFilter] = useState<string>('all');
  const [expandedKey, setExpandedKey] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return KLYVEX_RULES.filter((rule) => {
      if (packFilter === 'active' && rule.status !== 'active') return false;
      if (packFilter === 'runtime' && rule.status !== 'runtime_active') return false;
      if (packFilter === 'asvs' && !rule.pack.includes('asvs')) return false;
      if (packFilter === 'modules' && rule.pack !== '30-modules') return false;
      if (sevFilter !== 'all' && rule.severity !== sevFilter) return false;
      if (!q) return true;
      return (
        rule.id.toLowerCase().includes(q) ||
        rule.title.toLowerCase().includes(q) ||
        rule.category.toLowerCase().includes(q) ||
        rule.cwe.some((c) => c.toLowerCase().includes(q)) ||
        rule.owasp.some((o) => o.toLowerCase().includes(q))
      );
    });
  }, [query, packFilter, sevFilter]);

  const badgeForStatus = (status: KlyvexRule['status']) => {
    if (status === 'active') return <span className="badge badge-blue">CLI Active</span>;
    if (status === 'runtime_active') return <span className="badge badge-red">Runtime Live</span>;
    return <span className="badge">Reference Pack</span>;
  };

  const badgeForSeverity = (sev: KlyvexRule['severity']) => {
    if (sev === 'critical' || sev === 'high') {
      return <span className="badge badge-red">{sev}</span>;
    }
    if (sev === 'medium') {
      return <span className="badge badge-blue">{sev}</span>;
    }
    return <span className="badge">{sev}</span>;
  };

  return (
    <div>
      <section className="page-header">
        <div className="container">
          <div className="eyebrow">
            <span className="dot-blue" />
            <span>64 RULES · 10 ACTIVE CLI · 7 LIVE RUNTIME · 47 ASVS &amp; BREACH PACKS</span>
          </div>
          <h1>Rule Catalog.</h1>
          <p>
            Search active offline CodeGuard rules, PHP &amp; Node.js Shield Runtime detectors, and
            distilled OWASP ASVS 5.0 Do&apos;s and Don&apos;ts bundled directly inside v0.1.0.
          </p>
        </div>
      </section>

      <section className="section">
        <div className="container">
          {/* Search + Filters */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14, marginBottom: 24 }}>
            <input
              id="rules-search"
              name="rulesQuery"
              type="search"
              className="text-input"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search by rule ID (KLY-RT-006, KLY-TLS-001), CWE-639, OWASP, or keyword..."
              aria-label="Filter rules"
            />

            <div style={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
              <div className="chip-row" style={{ marginTop: 0 }}>
                {(
                  [
                    ['all', `All (${KLYVEX_RULES.length})`],
                    ['active', 'Active CLI (10)'],
                    ['runtime', 'Shield Runtime (7)'],
                    ['modules', '30-Modules Pack'],
                    ['asvs', 'OWASP ASVS 5.0'],
                  ] as Array<[PackFilter, string]>
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    className={`chip${packFilter === key ? ' active' : ''}`}
                    onClick={() => setPackFilter(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div className="chip-row" style={{ marginTop: 0 }}>
                {['all', 'critical', 'high', 'medium', 'low'].map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    className={`chip${sevFilter === sev ? ' active' : ''}`}
                    onClick={() => setSevFilter(sev)}
                  >
                    {sev === 'all' ? 'Any Severity' : sev.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div style={{ fontSize: '0.84rem', color: 'var(--text-dim)', marginBottom: 14 }}>
            Showing {filtered.length} of {KLYVEX_RULES.length} rules
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {filtered.map((rule, idx) => {
              const rowKey = `${rule.id}-${rule.pack}-${idx}`;
              const hasDetails = rule.dos.length > 0 || rule.donts.length > 0;
              const isOpen = expandedKey === rowKey;

              return (
                <div key={rowKey} className="card" style={{ padding: '18px 20px' }}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      flexWrap: 'wrap',
                      gap: 10,
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                      <code style={{ color: 'var(--text)', fontWeight: 700, fontSize: '0.92rem' }}>
                        {rule.id}
                      </code>
                      {badgeForStatus(rule.status)}
                      {badgeForSeverity(rule.severity)}
                      <span className="badge">{rule.category}</span>
                      {rule.cwe.slice(0, 2).map((c) => (
                        <span key={c} className="badge">
                          {c}
                        </span>
                      ))}
                    </div>

                    {hasDetails && (
                      <button
                        type="button"
                        className="copy-btn"
                        onClick={() => setExpandedKey(isOpen ? null : rowKey)}
                      >
                        {isOpen ? 'Hide Guidance' : "Do's & Don'ts"}
                      </button>
                    )}
                  </div>

                  <div style={{ marginTop: 10, color: 'var(--text-secondary)', fontWeight: 600 }}>
                    {rule.title}
                  </div>

                  {isOpen && hasDetails && (
                    <div
                      className="grid-2"
                      style={{
                        marginTop: 16,
                        paddingTop: 16,
                        borderTop: '1px solid var(--border)',
                      }}
                    >
                      <div>
                        <div className="badge badge-blue" style={{ marginBottom: 8 }}>
                          DO
                        </div>
                        <ul style={{ margin: 0, paddingLeft: 18, color: 'var(--text-muted)', fontSize: '0.88rem' }}>
                          {rule.dos.map((d) => (
                            <li key={d} style={{ marginBottom: 6 }}>
                              {d}
                            </li>
                          ))}
                        </ul>
                      </div>
                      <div>
                        <div className="badge badge-red" style={{ marginBottom: 8 }}>
                          DON&apos;T
                        </div>
                        <ul style={{ margin: 0, paddingLeft: 18, color: 'var(--text-muted)', fontSize: '0.88rem' }}>
                          {rule.donts.map((d) => (
                            <li key={d} style={{ marginBottom: 6 }}>
                              {d}
                            </li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
};
