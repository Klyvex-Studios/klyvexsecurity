// SPDX-License-Identifier: MPL-2.0
import React, { useState } from 'react';
import { DOCS_CATALOG } from '../data/docsCatalog';
import { KLYVEX_RULES } from '../data/rulesData';
import type { ThemeMode } from '../App';

export type RoutePath = '/' | '/architecture' | '/scan' | '/docs' | '/rules';

interface NavbarProps {
  currentPath: RoutePath;
  activeDocSlug: string | null;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onNavigate: (path: RoutePath, docSlug?: string) => void;
}

const NAV_ITEMS: Array<{ path: RoutePath; label: string; tag?: string }> = [
  { path: '/', label: 'Home' },
  { path: '/architecture', label: 'Pipeline Tree', tag: 'SVG' },
  { path: '/scan', label: 'GitHub Scanner', tag: 'LIVE' },
  { path: '/docs', label: 'Documentation', tag: String(DOCS_CATALOG.length) },
  { path: '/rules', label: 'Rule Catalog', tag: String(KLYVEX_RULES.length) },
];

const QUICK_DOC_LINKS = [
  { slug: 'readme', label: 'Overview (README)' },
  { slug: 'agents', label: 'AI Agent Guide (AGENTS.md)' },
  { slug: 'architecture', label: 'System Architecture' },
  { slug: 'vulnerability-dos-and-donts', label: "Vulnerability Do's & Don'ts" },
  { slug: 'rules-v0-1-rule-pack', label: 'v0.1 Rule Pack' },
  { slug: 'security', label: 'Security Policy' },
  { slug: 'release-process', label: 'Release Process' },
];

const SunIcon: React.FC = () => (
  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <circle cx="12" cy="12" r="4" />
    <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
  </svg>
);

const MoonIcon: React.FC = () => (
  <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
  </svg>
);

export const Navbar: React.FC<NavbarProps> = ({
  currentPath,
  activeDocSlug,
  theme,
  onToggleTheme,
  onNavigate,
}) => {
  const [mobileOpen, setMobileOpen] = useState(false);

  const go = (e: React.MouseEvent<HTMLAnchorElement>, path: RoutePath, docSlug?: string) => {
    e.preventDefault();
    setMobileOpen(false);
    onNavigate(path, docSlug);
  };

  const sidebarBody = (
    <div className="sidebar-inner">
      {/* Brand header */}
      <a href="/" className="sidebar-brand" onClick={(e) => go(e, '/')}>
        <img
          src="/logo-ks.png"
          alt="Klyvex Security KS logo"
          width={34}
          height={34}
          className="brand-logo"
        />
        <div className="sidebar-brand-text">
          <span className="sidebar-brand-name">Klyvex Security</span>
          <span className="sidebar-brand-sub">v0.1.0 · Local-First</span>
        </div>
      </a>

      {/* Appearance Switcher */}
      <div className="sidebar-theme-row">
        <button
          type="button"
          className="theme-switch-btn"
          onClick={onToggleTheme}
          role="switch"
          aria-checked={theme === 'light'}
          aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
        >
          <span className="theme-switch-label">
            {theme === 'dark' ? <MoonIcon /> : <SunIcon />}
            <span>{theme === 'dark' ? 'Dark Mode' : 'Light Mode'}</span>
          </span>
          <span className={`theme-switch-pill${theme === 'light' ? ' is-light' : ''}`}>
            <span className="theme-switch-thumb" />
          </span>
        </button>
      </div>

      {/* Primary site navigation */}
      <div className="sidebar-section">
        <div className="sidebar-section-label">Navigation</div>
        <nav className="sidebar-nav" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => {
            const isActive = currentPath === item.path;
            return (
              <a
                key={item.path}
                href={item.path}
                className={`sidebar-link${isActive ? ' active' : ''}`}
                onClick={(e) => go(e, item.path)}
              >
                <span>{item.label}</span>
                {item.tag && (
                  <span
                    className={`sidebar-tag${
                      item.path === '/scan'
                        ? ' is-red'
                        : item.path === '/architecture'
                          ? ' is-blue'
                          : ''
                    }`}
                  >
                    {item.tag}
                  </span>
                )}
              </a>
            );
          })}
        </nav>
      </div>

      {/* Quick jump to flagship docs */}
      <div className="sidebar-section">
        <div className="sidebar-section-label">Core Docs</div>
        <div className="sidebar-docs-list">
          {QUICK_DOC_LINKS.map((doc) => {
            const isCurrentDoc = currentPath === '/docs' && activeDocSlug === doc.slug;
            return (
              <a
                key={doc.slug}
                href={`/docs/${doc.slug}`}
                className={`sidebar-sublink${isCurrentDoc ? ' active' : ''}`}
                onClick={(e) => go(e, '/docs', doc.slug)}
              >
                {doc.label}
              </a>
            );
          })}
          <a
            href="/docs"
            className="sidebar-sublink is-all"
            onClick={(e) => go(e, '/docs')}
          >
            Browse all {DOCS_CATALOG.length} docs →
          </a>
        </div>
      </div>

      {/* Bottom Registry & GitHub footer */}
      <div className="sidebar-footer">
        <a
          href="/scan"
          className="btn btn-primary btn-sm"
          style={{ width: '100%', marginBottom: 10 }}
          onClick={(e) => go(e, '/scan')}
        >
          Quick Scan Repo
        </a>
        <div className="sidebar-registries">
          <a href="https://pypi.org/project/klyvex-codeguard/" target="_blank" rel="noopener noreferrer">
            PyPI
          </a>
          <a href="https://www.npmjs.com/package/klyvex-security" target="_blank" rel="noopener noreferrer">
            npm
          </a>
          <a href="https://packagist.org/packages/klyvex-studios/klyvex-security" target="_blank" rel="noopener noreferrer">
            PHP
          </a>
          <a href="https://github.com/Klyvex-Studios/klyvexsecurity" target="_blank" rel="noopener noreferrer">
            GitHub ↗
          </a>
        </div>
      </div>
    </div>
  );

  return (
    <>
      {/* Mobile / Tablet compact Liquid Glass top bar */}
      <div className="mobile-topbar-wrap">
        <header className="mobile-topbar">
          <a href="/" className="brand" onClick={(e) => go(e, '/')}>
            <img
              src="/logo-ks.png"
              alt="Klyvex Security KS logo"
              width={30}
              height={30}
              className="brand-logo"
            />
            <span>Klyvex Security</span>
          </a>
          <div className="mobile-topbar-actions">
            <button
              type="button"
              className="theme-icon-btn"
              onClick={onToggleTheme}
              aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
              title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
            >
              {theme === 'dark' ? <SunIcon /> : <MoonIcon />}
            </button>
            <button
              type="button"
              className="nav-mobile-toggle"
              aria-expanded={mobileOpen}
              aria-label="Open navigation sidebar"
              onClick={() => setMobileOpen((prev) => !prev)}
            >
              {mobileOpen ? 'Close' : 'Menu'}
            </button>
          </div>
        </header>
      </div>

      {/* Desktop persistent Liquid Glass Left Sidebar */}
      <aside className="left-sidebar" aria-label="Site sidebar">
        {sidebarBody}
      </aside>

      {/* Mobile slide-over Left Sidebar Drawer */}
      {mobileOpen && (
        <div
          className="mobile-sidebar-backdrop"
          role="presentation"
          onClick={() => setMobileOpen(false)}
        >
          <aside
            className="mobile-sidebar-drawer"
            aria-label="Mobile navigation sidebar"
            onClick={(e) => e.stopPropagation()}
          >
            {sidebarBody}
          </aside>
        </div>
      )}
    </>
  );
};
