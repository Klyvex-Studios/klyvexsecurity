// SPDX-License-Identifier: MPL-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');

test('vercel.json includes SPA rewrite and strict security headers', () => {
  const cfg = JSON.parse(fs.readFileSync(path.join(siteRoot, 'vercel.json'), 'utf8'));
  assert.ok(Array.isArray(cfg.rewrites) && cfg.rewrites.length >= 1);
  assert.equal(cfg.rewrites[0].destination, '/index.html');
  const headers = cfg.headers?.[0]?.headers ?? [];
  const names = new Set(headers.map((h) => h.key));
  assert.ok(names.has('Content-Security-Policy'));
  assert.ok(names.has('X-Frame-Options'));
  assert.ok(names.has('X-Content-Type-Options'));
});

test('all 5 multi-page components and rules data exist', () => {
  const required = [
    'src/pages/HomePage.tsx',
    'src/pages/ArchitecturePage.tsx',
    'src/pages/ScanPage.tsx',
    'src/pages/DocsPage.tsx',
    'src/pages/RulesPage.tsx',
    'src/components/ArchitectureTree.tsx',
    'src/lib/githubScanner.ts',
    'src/data/rulesData.ts',
  ];
  for (const rel of required) {
    assert.ok(fs.existsSync(path.join(siteRoot, rel)), `Missing required site file: ${rel}`);
  }
});

test('no unsafe dynamic evaluation or innerHTML in site/src', () => {
  const srcDir = path.join(siteRoot, 'src');
  const walk = (dir) => {
    let out = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) out = out.concat(walk(full));
      else if (/\.(ts|tsx)$/.test(entry.name)) out.push(full);
    }
    return out;
  };
  for (const file of walk(srcDir)) {
    const text = fs.readFileSync(file, 'utf8');
    assert.equal(/\beval\s*\(/.test(text), false, `Disallowed eval in ${file}`);
    assert.equal(/dangerouslySetInnerHTML/.test(text), false, `Disallowed dangerouslySetInnerHTML in ${file}`);
  }
});
