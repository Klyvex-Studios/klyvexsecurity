// SPDX-License-Identifier: MPL-2.0
import React, { useEffect, useState } from 'react';
import { Navbar, type RoutePath } from './components/Navbar';
import { Footer } from './components/Footer';
import { HomePage } from './pages/HomePage';
import { ArchitecturePage } from './pages/ArchitecturePage';
import { ScanPage } from './pages/ScanPage';
import { DocsPage } from './pages/DocsPage';
import { RulesPage } from './pages/RulesPage';

function normalizePath(pathname: string): RoutePath {
  const clean = pathname.replace(/\/+$/, '') || '/';
  if (clean === '/architecture') return '/architecture';
  if (clean === '/scan') return '/scan';
  if (clean === '/docs') return '/docs';
  if (clean === '/rules') return '/rules';
  return '/';
}

const PAGE_META: Record<RoutePath, { title: string; description: string; url: string }> = {
  '/': {
    title: 'Klyvex Security — Deterministic-First Developer Security',
    description:
      'Local-first static CodeGuard CLI (PyPI) and zero-dependency PHP/Node.js Shield Runtime (npm, Packagist) for deterministic web application security.',
    url: 'https://security.klyvex-studios.tech/',
  },
  '/architecture': {
    title: 'Architecture Pipeline Tree — Klyvex Security',
    description:
      'Interactive expanding tree map showing how Klyvex CodeGuard CLI and Shield Runtime detect leaked secrets, AppSec sinks, BOLA sweeps, and race bursts.',
    url: 'https://security.klyvex-studios.tech/architecture',
  },
  '/scan': {
    title: 'Public GitHub Repo Quick-Scan — Klyvex Security',
    description:
      'Run a client-side bounded Klyvex CodeGuard security scan against any public GitHub repository with fail-closed redaction.',
    url: 'https://security.klyvex-studios.tech/scan',
  },
  '/docs': {
    title: 'Documentation Hub — Klyvex Security',
    description:
      'Quick start, CodeGuard CLI exit codes, PHP & Node.js Shield Runtime guides, privacy redaction guarantees, and AGENTS.md workflow.',
    url: 'https://security.klyvex-studios.tech/docs',
  },
  '/rules': {
    title: 'Rule Catalog (64 Rules) — Klyvex Security',
    description:
      'Searchable catalog of all 10 active CodeGuard CLI rules, 7 PHP/Node.js Shield Runtime detectors, and 47 OWASP ASVS 5.0 Do’s and Don’ts packs.',
    url: 'https://security.klyvex-studios.tech/rules',
  },
};

function upsertMeta(selector: string, content: string): void {
  const el = document.querySelector<HTMLMetaElement>(selector);
  if (el) el.content = content;
}

export const App: React.FC = () => {
  const [currentPath, setCurrentPath] = useState<RoutePath>(() =>
    normalizePath(window.location.pathname)
  );

  useEffect(() => {
    const onPopState = () => {
      setCurrentPath(normalizePath(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    const meta = PAGE_META[currentPath];
    document.title = meta.title;
    upsertMeta('meta[name="description"]', meta.description);
    upsertMeta('meta[property="og:title"]', meta.title);
    upsertMeta('meta[property="og:description"]', meta.description);
    upsertMeta('meta[property="og:url"]', meta.url);
    upsertMeta('meta[name="twitter:title"]', meta.title);
    upsertMeta('meta[name="twitter:description"]', meta.description);
    const canonical = document.querySelector<HTMLLinkElement>('link[rel="canonical"]');
    if (canonical) canonical.href = meta.url;
  }, [currentPath]);

  const handleNavigate = (path: RoutePath) => {
    if (path !== currentPath) {
      window.history.pushState({}, '', path);
      setCurrentPath(path);
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="site-shell">
      <Navbar currentPath={currentPath} onNavigate={handleNavigate} />
      <main className="site-main">
        {currentPath === '/' && <HomePage onNavigate={handleNavigate} />}
        {currentPath === '/architecture' && <ArchitecturePage onNavigate={handleNavigate} />}
        {currentPath === '/scan' && <ScanPage />}
        {currentPath === '/docs' && <DocsPage />}
        {currentPath === '/rules' && <RulesPage />}
      </main>
      <Footer onNavigate={handleNavigate} />
    </div>
  );
};
