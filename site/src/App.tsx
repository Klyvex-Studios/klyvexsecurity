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

const PAGE_TITLES: Record<RoutePath, string> = {
  '/': 'Klyvex Security — Deterministic-First Developer Security',
  '/architecture': 'Architecture Pipeline Tree — Klyvex Security',
  '/scan': 'Public GitHub Repo Scanner — Klyvex Security',
  '/docs': 'Documentation Hub — Klyvex Security',
  '/rules': 'Rule Catalog — Klyvex Security',
};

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
    document.title = PAGE_TITLES[currentPath];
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
