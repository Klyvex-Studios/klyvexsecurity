// SPDX-License-Identifier: MPL-2.0
import React, { useEffect, useState } from 'react';
import { Navbar, type RoutePath } from './components/Navbar';
import { Footer } from './components/Footer';
import { KsGravityCanvas } from './components/KsGravityCanvas';
import { HomePage } from './pages/HomePage';
import { ArchitecturePage } from './pages/ArchitecturePage';
import { ScanPage } from './pages/ScanPage';
import { DocsPage } from './pages/DocsPage';
import { RulesPage } from './pages/RulesPage';
import { findDocBySlug } from './data/docsCatalog';
import {
  getNextPhaseDelayMs,
  getSeasonalPhase,
  type SeasonalPhase,
} from './lib/seasonalTheme';

interface ParsedLocation {
  path: RoutePath;
  docSlug: string | null;
}

function parseLocation(pathname: string): ParsedLocation {
  const clean = pathname.replace(/\/+$/, '') || '/';
  if (clean === '/architecture') return { path: '/architecture', docSlug: null };
  if (clean === '/scan') return { path: '/scan', docSlug: null };
  if (clean === '/rules') return { path: '/rules', docSlug: null };
  if (clean === '/docs') return { path: '/docs', docSlug: null };
  if (clean.startsWith('/docs/')) {
    const slug = decodeURIComponent(clean.slice('/docs/'.length));
    return { path: '/docs', docSlug: slug || null };
  }
  return { path: '/', docSlug: null };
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
    title: 'Documentation Hub (134 Docs) — Klyvex Security',
    description:
      'Browse all Klyvex Security repository documentation: README, AGENTS.md, Architecture, Vulnerability Do’s & Don’ts, Rule Packs, and Validation Reports.',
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

export type ThemeMode = 'dark' | 'light';

function readInitialTheme(): ThemeMode {
  try {
    return window.localStorage.getItem('klyvex-theme') === 'light' ? 'light' : 'dark';
  } catch {
    return 'dark';
  }
}

export const App: React.FC = () => {
  const [loc, setLoc] = useState<ParsedLocation>(() => parseLocation(window.location.pathname));
  const [theme, setTheme] = useState<ThemeMode>(readInitialTheme);
  const [seasonalPhase, setSeasonalPhase] = useState<SeasonalPhase>(() => getSeasonalPhase());

  useEffect(() => {
    const delayMs = getNextPhaseDelayMs();
    if (delayMs === null) return undefined;
    if (delayMs <= 0) {
      setSeasonalPhase(getSeasonalPhase());
      return undefined;
    }
    if (delayMs <= 2147483647) {
      const id = window.setTimeout(() => setSeasonalPhase(getSeasonalPhase()), delayMs + 50);
      return () => window.clearTimeout(id);
    }
    return undefined;
  }, [seasonalPhase]);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    upsertMeta('meta[name="theme-color"]', theme === 'light' ? '#f6f8fc' : '#050505');
    try {
      window.localStorage.setItem('klyvex-theme', theme);
    } catch {
      // ignore storage errors in restricted environments
    }
  }, [theme]);

  const handleToggleTheme = () => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  };

  useEffect(() => {
    const onPopState = () => {
      setLoc(parseLocation(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    const baseMeta = PAGE_META[loc.path];
    const doc = loc.path === '/docs' && loc.docSlug ? findDocBySlug(loc.docSlug) : undefined;
    const title = doc ? `${doc.title} — Klyvex Security Docs` : baseMeta.title;
    const description = doc ? doc.summary : baseMeta.description;
    const url = doc ? `https://security.klyvex-studios.tech/docs/${doc.slug}` : baseMeta.url;

    document.title = title;
    upsertMeta('meta[name="description"]', description);
    upsertMeta('meta[property="og:title"]', title);
    upsertMeta('meta[property="og:description"]', description);
    upsertMeta('meta[property="og:url"]', url);
    upsertMeta('meta[name="twitter:title"]', title);
    upsertMeta('meta[name="twitter:description"]', description);
    const canonical = document.querySelector<HTMLLinkElement>('link[rel="canonical"]');
    if (canonical) canonical.href = url;
  }, [loc]);

  const handleNavigate = (path: RoutePath, docSlug?: string) => {
    const targetUrl =
      path === '/docs' && docSlug ? `/docs/${encodeURIComponent(docSlug)}` : path;
    const nextLoc: ParsedLocation = {
      path,
      docSlug: path === '/docs' ? (docSlug ?? null) : null,
    };
    if (window.location.pathname !== targetUrl) {
      window.history.pushState({}, '', targetUrl);
    }
    setLoc(nextLoc);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="app-layout">
      {seasonalPhase !== 'evergreen' && (
        <KsGravityCanvas showCrest={loc.path === '/'} phase={seasonalPhase} />
      )}
      <Navbar
        currentPath={loc.path}
        activeDocSlug={loc.docSlug}
        theme={theme}
        onToggleTheme={handleToggleTheme}
        onNavigate={handleNavigate}
      />
      <div className="app-content-shell">
        <main className="site-main">
          {loc.path === '/' && (
            <HomePage
              onNavigate={(p) => handleNavigate(p)}
              seasonalPhase={seasonalPhase}
            />
          )}
          {loc.path === '/architecture' && (
            <ArchitecturePage onNavigate={(p) => handleNavigate(p)} />
          )}
          {loc.path === '/scan' && <ScanPage />}
          {loc.path === '/docs' && (
            <DocsPage
              activeSlug={loc.docSlug}
              onSelectDoc={(slug) => handleNavigate('/docs', slug ?? undefined)}
            />
          )}
          {loc.path === '/rules' && <RulesPage />}
        </main>
        <Footer onNavigate={(p) => handleNavigate(p)} />
      </div>
    </div>
  );
};
