// SPDX-License-Identifier: MPL-2.0
import React, { useEffect, useRef, useState } from 'react';
import type { RoutePath } from '../components/Navbar';
import { KsGravityCanvas } from '../components/KsGravityCanvas';
import { isKsGravityActive, KS_GRAVITY_CUTOFF_UTC } from '../lib/seasonalTheme';

interface HomePageProps {
  onNavigate: (path: RoutePath) => void;
}

type PkgKey = 'pypi' | 'npm' | 'packagist';

const PACKAGES: Record<PkgKey, { label: string; cmd: string; url: string; registry: string }> = {
  pypi: {
    label: 'Python · CodeGuard CLI',
    cmd: 'pip install klyvex-codeguard',
    url: 'https://pypi.org/project/klyvex-codeguard/',
    registry: 'PyPI v0.1.0',
  },
  npm: {
    label: 'Node.js · Shield Runtime',
    cmd: 'npm install klyvex-security',
    url: 'https://www.npmjs.com/package/klyvex-security',
    registry: 'npm v0.1.0',
  },
  packagist: {
    label: 'PHP 8.1+ · Shield Runtime',
    cmd: 'composer require klyvex-studios/klyvex-security',
    url: 'https://packagist.org/packages/klyvex-studios/klyvex-security',
    registry: 'Packagist v0.1.0',
  },
};

export const HomePage: React.FC<HomePageProps> = ({ onNavigate }) => {
  const [pkg, setPkg] = useState<PkgKey>('pypi');
  const [copied, setCopied] = useState(false);
  const [gravityEnabled, setGravityEnabled] = useState<boolean>(() => isKsGravityActive());
  const heroRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!gravityEnabled) return;
    const remainingMs = KS_GRAVITY_CUTOFF_UTC - Date.now();
    if (remainingMs <= 0) {
      setGravityEnabled(false);
      return;
    }
    // Schedule silent transition if cutoff falls within JS 32-bit timer range (~24.8 days)
    if (remainingMs <= 2147483647) {
      const id = window.setTimeout(() => setGravityEnabled(false), remainingMs);
      return () => window.clearTimeout(id);
    }
    return undefined;
  }, [gravityEnabled]);

  const activePkg = PACKAGES[pkg];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activePkg.cmd);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div>
      {/* Hero with Full-Bleed Interactive KS Gravity Background Overlay */}
      <section ref={heroRef} className="hero-section">
        {gravityEnabled ? (
          <KsGravityCanvas containerRef={heroRef} />
        ) : (
          <div className="hero-evergreen-bg" aria-hidden="true">
            <div className="hero-evergreen-crest">
              <div className="evergreen-orbit-ring" />
              <div className="evergreen-glass-medallion">
                <img
                  src="/logo-ks.png"
                  alt=""
                  className="evergreen-crest-img"
                />
              </div>
            </div>
          </div>
        )}
        <div className="container hero-overlay-container">
          <div className="hero-content">
            <div className="eyebrow">
              <span className="dot-blue" />
              <span>v0.1.0 LIVE ON PYPI · NPM · PACKAGIST</span>
              <span className="dot-red" />
            </div>

            <h1 className="hero-title">
              Deterministic-First
              <br />
              Developer <span className="accent-blue">Security</span>.
            </h1>

            <p className="hero-subtitle">
              Local-first static analysis (CodeGuard CLI) paired with zero-dependency PHP &amp; Node.js
              runtime protection (Shield Runtime). Catch leaked credentials, AppSec sinks, BOLA/IDOR
              sweeps, and payment race bursts without uploading your codebase.
            </p>

            <div className="hero-actions">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => onNavigate('/architecture')}
              >
                Explore Pipeline Tree →
              </button>
              <button
                type="button"
                className="btn btn-blue"
                onClick={() => onNavigate('/scan')}
              >
                Scan a Public GitHub Repo
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => onNavigate('/docs')}
              >
                Read Documentation
              </button>
            </div>

            {/* Install Switcher */}
            <div className="install-box">
              <div className="install-tabs">
                <div className="install-tab-group">
                  {(['pypi', 'npm', 'packagist'] as PkgKey[]).map((key) => (
                    <button
                      key={key}
                      type="button"
                      className={`install-tab${pkg === key ? ' active' : ''}`}
                      onClick={() => setPkg(key)}
                    >
                      {key.toUpperCase()}
                    </button>
                  ))}
                </div>
                <a
                  href={activePkg.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="badge badge-blue"
                >
                  {activePkg.registry} ↗
                </a>
              </div>
              <div className="install-cmd-row">
                <div className="install-cmd">
                  <span className="prompt">$</span>
                  {activePkg.cmd}
                </div>
                <button type="button" className="copy-btn" onClick={handleCopy}>
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Metrics Strip */}
      <section className="container">
        <div className="stats-strip">
          <div className="stat-cell">
            <div className="stat-value">0</div>
            <div className="stat-label">Third-Party Core Runtime Dependencies</div>
          </div>
          <div className="stat-cell">
            <div className="stat-value is-blue">16.96 MiB</div>
            <div className="stat-label">Measured Peak Scan RAM Footprint</div>
          </div>
          <div className="stat-cell">
            <div className="stat-value">64 Rules</div>
            <div className="stat-label">57 Bundled Catalog + 7 Live Runtime Detectors</div>
          </div>
          <div className="stat-cell">
            <div className="stat-value is-red">100%</div>
            <div className="stat-label">Fail-Closed Secret &amp; Resource Redaction</div>
          </div>
        </div>
      </section>

      {/* Three Clean Pillars linking to dedicated pages */}
      <section className="section">
        <div className="container">
          <h2 className="section-heading">Built as separate layers. Zero single-page clutter.</h2>
          <p className="section-sub">
            Inspect how static checks and runtime guards connect, run a quick browser check against
            any public GitHub repository, or dive straight into CLI &amp; runtime integration guides.
          </p>

          <div className="grid-3">
            <div
              className="card card-interactive"
              role="button"
              tabIndex={0}
              onClick={() => onNavigate('/architecture')}
              onKeyDown={(e) => e.key === 'Enter' && onNavigate('/architecture')}
              style={{ cursor: 'pointer' }}
            >
              <span className="badge badge-blue">Interactive Diagram</span>
              <h3>Expanding Pipeline Tree</h3>
              <p>
                Step through how Klyvex routes repositories and HTTP traffic through Git Hygiene,
                AppSec Sinks, Offline Advisories, BOLA sweeps, and redacted SARIF/JSON gates.
              </p>
              <div className="card-link-cue blue">Open Architecture Map →</div>
            </div>

            <div
              className="card card-interactive"
              role="button"
              tabIndex={0}
              onClick={() => onNavigate('/scan')}
              onKeyDown={(e) => e.key === 'Enter' && onNavigate('/scan')}
              style={{ cursor: 'pointer' }}
            >
              <span className="badge badge-red">Live Browser Tool</span>
              <h3>Public GitHub Quick-Scan</h3>
              <p>
                Paste any public GitHub URL to inspect tracked secrets, .gitignore hygiene,
                manifests, and high-signal AppSec sinks directly in your browser.
              </p>
              <div className="card-link-cue red">Launch Repo Scanner →</div>
            </div>

            <div
              className="card card-interactive"
              role="button"
              tabIndex={0}
              onClick={() => onNavigate('/rules')}
              onKeyDown={(e) => e.key === 'Enter' && onNavigate('/rules')}
              style={{ cursor: 'pointer' }}
            >
              <span className="badge">OWASP ASVS 5.0</span>
              <h3>Searchable Rule Catalog</h3>
              <p>
                Browse all 10 active offline CodeGuard rules, 7 PHP/Node.js Shield Runtime
                detectors, and the 47 distilled ASVS &amp; breach-lesson reference packs.
              </p>
              <div className="card-link-cue">Browse 64 Rules →</div>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
};
