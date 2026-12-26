// SPDX-License-Identifier: MPL-2.0
import React, { useState } from 'react';

export type RoutePath = '/' | '/architecture' | '/scan' | '/docs' | '/rules';

interface NavbarProps {
  currentPath: RoutePath;
  onNavigate: (path: RoutePath) => void;
}

const NAV_ITEMS: Array<{ path: RoutePath; label: string }> = [
  { path: '/', label: 'Home' },
  { path: '/architecture', label: 'Architecture' },
  { path: '/scan', label: 'Scanner' },
  { path: '/docs', label: 'Docs' },
  { path: '/rules', label: 'Rules' },
];

export const Navbar: React.FC<NavbarProps> = ({ currentPath, onNavigate }) => {
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleNav = (e: React.MouseEvent<HTMLAnchorElement>, path: RoutePath) => {
    e.preventDefault();
    setMobileOpen(false);
    onNavigate(path);
  };

  return (
    <header className="navbar">
      <div className="container navbar-inner">
        <a href="/" className="brand" onClick={(e) => handleNav(e, '/')}>
          <svg width="26" height="26" viewBox="0 0 64 64" fill="none" aria-hidden="true">
            <rect width="64" height="64" rx="14" fill="#0D0D12" stroke="#2D2D38" strokeWidth="2" />
            <path
              d="M32 11L49 18.5V33C49 44 41.8 52 32 55C22.2 52 15 44 15 33V18.5L32 11Z"
              stroke="#FFFFFF"
              strokeWidth="3"
            />
            <path
              d="M24.5 24.5V39.5M24.5 32L34.5 24.5M29.2 29L37.5 39.5"
              stroke="#3B82F6"
              strokeWidth="3.2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <circle cx="43.5" cy="22.5" r="2.8" fill="#EF4444" />
          </svg>
          <span>Klyvex Security</span>
          <span className="brand-version">v0.1.0</span>
        </a>

        <nav className="nav-links" aria-label="Primary navigation">
          {NAV_ITEMS.map((item) => (
            <a
              key={item.path}
              href={item.path}
              className={`nav-link${currentPath === item.path ? ' active' : ''}`}
              onClick={(e) => handleNav(e, item.path)}
            >
              {item.label}
            </a>
          ))}
        </nav>

        <div className="nav-actions">
          <a
            href="https://github.com/Klyvex-Studios/klyvexsecurity"
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-ghost btn-sm"
          >
            GitHub
          </a>
          <a
            href="/scan"
            className="btn btn-primary btn-sm"
            onClick={(e) => handleNav(e, '/scan')}
          >
            Quick Scan
          </a>
        </div>

        <button
          type="button"
          className="nav-mobile-toggle"
          aria-expanded={mobileOpen}
          aria-label="Toggle navigation menu"
          onClick={() => setMobileOpen((prev) => !prev)}
        >
          {mobileOpen ? 'Close' : 'Menu'}
        </button>
      </div>

      {mobileOpen && (
        <div className="navbar-mobile-drawer">
          {NAV_ITEMS.map((item) => (
            <a
              key={item.path}
              href={item.path}
              className={`nav-link${currentPath === item.path ? ' active' : ''}`}
              onClick={(e) => handleNav(e, item.path)}
            >
              {item.label}
            </a>
          ))}
          <a
            href="https://github.com/Klyvex-Studios/klyvexsecurity"
            target="_blank"
            rel="noopener noreferrer"
            className="nav-link"
          >
            GitHub Repository
          </a>
        </div>
      )}
    </header>
  );
};
