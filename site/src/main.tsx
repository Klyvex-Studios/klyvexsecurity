// SPDX-License-Identifier: MPL-2.0
import React from 'react';
import ReactDOM from 'react-dom/client';
import { App } from './App';
import './styles/theme.css';

// Apply saved theme before initial render to prevent flash
try {
  const saved = window.localStorage.getItem('klyvex-theme');
  const initialTheme = saved === 'light' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', initialTheme);
} catch {
  document.documentElement.setAttribute('data-theme', 'dark');
}

const rootEl = document.getElementById('root');
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <App />
    </React.StrictMode>
  );
}
