// SPDX-License-Identifier: MPL-2.0
import React, { useEffect, useMemo, useState } from 'react';
import {
  DOCS_CATALOG,
  DOC_CATEGORIES,
  findDocBySlug,
  type DocEntry,
} from '../data/docsCatalog';
import { MarkdownView } from '../components/MarkdownView';

interface DocsPageProps {
  activeSlug: string | null;
  onSelectDoc: (slug: string | null) => void;
}

const contentCache = new Map<string, string>();

export const DocsPage: React.FC<DocsPageProps> = ({ activeSlug, onSelectDoc }) => {
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<string>('Start Here & Core Guides');
  const [markdown, setMarkdown] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const selectedDoc: DocEntry | undefined = useMemo(
    () => (activeSlug ? findDocBySlug(activeSlug) : undefined),
    [activeSlug]
  );

  useEffect(() => {
    if (!selectedDoc) {
      setMarkdown('');
      setLoadError(null);
      return;
    }

    const cached = contentCache.get(selectedDoc.slug);
    if (cached !== undefined) {
      setMarkdown(cached);
      setLoadError(null);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setLoadError(null);

    fetch(`/docs-content/${encodeURIComponent(selectedDoc.slug)}.md`)
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status} while loading ${selectedDoc.sourcePath}`);
        return res.text();
      })
      .then((text) => {
        if (cancelled) return;
        contentCache.set(selectedDoc.slug, text);
        setMarkdown(text);
      })
      .catch((err) => {
        if (cancelled) return;
        setLoadError(err instanceof Error ? err.message : 'Unable to load document.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [selectedDoc]);

  const filteredDocs = useMemo(() => {
    const q = query.trim().toLowerCase();
    return DOCS_CATALOG.filter((doc) => {
      if (!q && category !== 'ALL' && doc.category !== category) return false;
      if (!q) return true;
      return (
        doc.title.toLowerCase().includes(q) ||
        doc.sourcePath.toLowerCase().includes(q) ||
        doc.summary.toLowerCase().includes(q) ||
        doc.category.toLowerCase().includes(q) ||
        doc.headings.some((h) => h.toLowerCase().includes(q))
      );
    });
  }, [query, category]);

  const currentIdx = selectedDoc
    ? DOCS_CATALOG.findIndex((d) => d.slug === selectedDoc.slug)
    : -1;
  const prevDoc = currentIdx > 0 ? DOCS_CATALOG[currentIdx - 1] : null;
  const nextDoc =
    currentIdx >= 0 && currentIdx < DOCS_CATALOG.length - 1
      ? DOCS_CATALOG[currentIdx + 1]
      : null;

  return (
    <div>
      <section className="page-header">
        <div className="container">
          <div className="eyebrow">
            <span className="dot-blue" />
            <span>FULL REPOSITORY DOCS · {DOCS_CATALOG.length} MARKDOWN FILES SYNCED</span>
          </div>
          <h1>{selectedDoc ? selectedDoc.title : 'Klyvex Documentation Hub.'}</h1>
          <p>
            {selectedDoc
              ? `${selectedDoc.category} · Source: ${selectedDoc.sourcePath} (${selectedDoc.wordCount.toLocaleString()} words)`
              : 'Every Markdown guide, architecture report, security policy, AI agent runbook, and CodeGuard specification synced straight from the repository.'}
          </p>
        </div>
      </section>

      <section className="section">
        <div className="container">
          {selectedDoc ? (
            <div className="doc-reader-shell">
              {/* Top reader bar */}
              <div className="doc-reader-bar glass-surface">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => onSelectDoc(null)}
                >
                  ← All {DOCS_CATALOG.length} Docs
                </button>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <span className="badge badge-blue">{selectedDoc.category}</span>
                  <a
                    href={`https://github.com/Klyvex-Studios/klyvexsecurity/blob/main/${selectedDoc.sourcePath}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="btn btn-ghost btn-sm"
                  >
                    View on GitHub ↗
                  </a>
                </div>
              </div>

              {/* Document body */}
              <div className="card doc-reader-card">
                {loading && (
                  <p style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                    Loading {selectedDoc.sourcePath}...
                  </p>
                )}
                {loadError && (
                  <p style={{ color: '#fca5a5' }}>Could not load document: {loadError}</p>
                )}
                {!loading && !loadError && markdown && (
                  <MarkdownView
                    markdown={markdown}
                    onOpenDocSlug={(slug) => onSelectDoc(slug)}
                  />
                )}
              </div>

              {/* Prev / Next doc navigation */}
              <div className="doc-pager">
                {prevDoc ? (
                  <button
                    type="button"
                    className="card card-interactive doc-pager-btn"
                    onClick={() => onSelectDoc(prevDoc.slug)}
                  >
                    <span className="doc-pager-dir">← Previous</span>
                    <strong>{prevDoc.title}</strong>
                  </button>
                ) : (
                  <div />
                )}
                {nextDoc && (
                  <button
                    type="button"
                    className="card card-interactive doc-pager-btn is-next"
                    onClick={() => onSelectDoc(nextDoc.slug)}
                  >
                    <span className="doc-pager-dir">Next →</span>
                    <strong>{nextDoc.title}</strong>
                  </button>
                )}
              </div>
            </div>
          ) : (
            <div>
              {/* Search + Category Bar */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14, marginBottom: 24 }}>
                <input
                  id="docs-search"
                  name="docsQuery"
                  type="search"
                  className="text-input"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={`Search all ${DOCS_CATALOG.length} docs (README, AGENTS.md, ASVS, BOLA, release, PHP/Node parity, acceptance specs)...`}
                  aria-label="Search documentation"
                />
                <div className="docs-nav-bar" style={{ margin: 0 }}>
                  <button
                    type="button"
                    className={`btn btn-sm ${category === 'ALL' ? 'btn-primary' : 'btn-secondary'}`}
                    onClick={() => setCategory('ALL')}
                  >
                    All ({DOCS_CATALOG.length})
                  </button>
                  {DOC_CATEGORIES.map((cat) => {
                    const count = DOCS_CATALOG.filter((d) => d.category === cat).length;
                    return (
                      <button
                        key={cat}
                        type="button"
                        className={`btn btn-sm ${category === cat ? 'btn-primary' : 'btn-secondary'}`}
                        onClick={() => setCategory(cat)}
                      >
                        {cat} ({count})
                      </button>
                    );
                  })}
                </div>
              </div>

              <div style={{ fontSize: '0.84rem', color: 'var(--text-dim)', marginBottom: 16 }}>
                Showing {filteredDocs.length} of {DOCS_CATALOG.length} synced repository docs
              </div>

              <div className="grid-2">
                {filteredDocs.map((doc) => (
                  <a
                    key={doc.slug}
                    href={`/docs/${doc.slug}`}
                    className="card card-interactive doc-index-card"
                    onClick={(e) => {
                      e.preventDefault();
                      onSelectDoc(doc.slug);
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                        flexWrap: 'wrap',
                      }}
                    >
                      <span
                        className={`badge ${
                          doc.category === 'Start Here & Core Guides' ? 'badge-blue' : ''
                        }`}
                      >
                        {doc.sourcePath}
                      </span>
                      <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.74rem', color: 'var(--text-dim)' }}>
                        {doc.wordCount.toLocaleString()} words
                      </span>
                    </div>
                    <h3 style={{ marginTop: 12 }}>{doc.title}</h3>
                    <p>{doc.summary}</p>
                    <div className="card-link-cue blue">Open Document →</div>
                  </a>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
