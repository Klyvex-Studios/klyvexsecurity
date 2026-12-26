// SPDX-License-Identifier: MPL-2.0
import React from 'react';
import { ArchitectureTree } from '../components/ArchitectureTree';
import type { RoutePath } from '../components/Navbar';

interface ArchitecturePageProps {
  onNavigate: (path: RoutePath) => void;
}

export const ArchitecturePage: React.FC<ArchitecturePageProps> = ({ onNavigate }) => {
  return (
    <div>
      <section className="page-header">
        <div className="container-wide">
          <div className="eyebrow">
            <span className="dot-blue" />
            <span>INTERACTIVE PIPELINE VISUALIZER</span>
          </div>
          <h1>How Klyvex Scans &amp; Defends.</h1>
          <p>
            Watch the deterministic execution tree expand across static CodeGuard CLI rules and
            in-process Shield Runtime middleware. Click any node to highlight its lineage and
            inspect exact CLI hooks and fail-closed JSON envelopes.
          </p>
        </div>
      </section>

      <section className="section">
        <div className="container-wide">
          <ArchitectureTree />

          <div
            className="card"
            style={{
              marginTop: 28,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: 16,
            }}
          >
            <div>
              <h3 style={{ margin: '0 0 4px' }}>Ready to test Klyvex on a real repository?</h3>
              <p>
                Run an instant bounded check in your browser on any public GitHub repo or explore
                the full CLI &amp; runtime guides.
              </p>
            </div>
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
              <button type="button" className="btn btn-primary" onClick={() => onNavigate('/scan')}>
                Open Repo Scanner →
              </button>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => onNavigate('/docs')}
              >
                Read Docs Hub
              </button>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
};
