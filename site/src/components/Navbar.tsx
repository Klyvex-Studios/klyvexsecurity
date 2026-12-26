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
    <div className="navbar-wrap">
      <header className="navbar">
        <div className="navbar-inner">
          <a href="/" className="brand" onClick={(e) => handleNav(e, '/')}>
            <img
              src="/logo-ks.png"
              alt="Klyvex Security KS logo"
              width={32}
              height={32}
              className="brand-logo"
            />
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
              GitHub Repository ↗
            </a>
          </div>
        )}
      </header>
    </div>
  );
};
