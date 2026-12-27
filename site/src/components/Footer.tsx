// SPDX-License-Identifier: MPL-2.0
import React from 'react';
import type { RoutePath } from './Navbar';

interface FooterProps {
  onNavigate: (path: RoutePath) => void;
}

export const Footer: React.FC<FooterProps> = ({ onNavigate }) => {
  const go = (e: React.MouseEvent<HTMLAnchorElement>, path: RoutePath) => {
    e.preventDefault();
    onNavigate(path);
  };

  return (
    <footer className="footer">
      <div className="container footer-inner">
        <div>
          <strong style={{ color: 'var(--text)' }}>Klyvex Security</strong> · Deterministic-first developer
          security · MPL-2.0 Open Source
        </div>
        <div className="footer-links">
          <a href="/architecture" onClick={(e) => go(e, '/architecture')}>
            Architecture
          </a>
          <a href="/scan" onClick={(e) => go(e, '/scan')}>
            Repo Scanner
          </a>
          <a href="/docs" onClick={(e) => go(e, '/docs')}>
            Docs
          </a>
          <a href="/rules" onClick={(e) => go(e, '/rules')}>
            Rules
          </a>
          <a
            href="https://www.klyvex-studios.tech/blog"
            target="_blank"
            rel="noopener noreferrer"
          >
            Studio News
          </a>
          <a
            href="https://pypi.org/project/klyvex-codeguard/"
            target="_blank"
            rel="noopener noreferrer"
          >
            PyPI
          </a>
          <a
            href="https://www.npmjs.com/package/klyvex-security"
            target="_blank"
            rel="noopener noreferrer"
          >
            npm
          </a>
          <a
            href="https://packagist.org/packages/klyvex-studios/klyvex-security"
            target="_blank"
            rel="noopener noreferrer"
          >
            Packagist
          </a>
          <a
            href="https://github.com/Klyvex-Studios/klyvexsecurity"
            target="_blank"
            rel="noopener noreferrer"
          >
            GitHub
          </a>
        </div>
      </div>
    </footer>
  );
};
