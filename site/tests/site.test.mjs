// SPDX-License-Identifier: MPL-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');

test('vercel.json includes SPA rewrite excluding SEO and docs-content assets', () => {
  const cfg = JSON.parse(fs.readFileSync(path.join(siteRoot, 'vercel.json'), 'utf8'));
  assert.ok(Array.isArray(cfg.rewrites) && cfg.rewrites.length >= 1);
  assert.equal(cfg.rewrites[0].destination, '/index.html');
  assert.ok(cfg.rewrites[0].source.includes('sitemap'));
  assert.ok(cfg.rewrites[0].source.includes('robots'));
  assert.ok(cfg.rewrites[0].source.includes('docs-content'));
  const allHeaders = (cfg.headers ?? []).flatMap((h) => h.headers ?? []);
  const headerMap = new Map(allHeaders.map((h) => [h.key, h.value]));
  assert.ok(headerMap.has('Strict-Transport-Security'));
  assert.ok(headerMap.get('Strict-Transport-Security').includes('max-age=63072000'));
  assert.ok(headerMap.get('Strict-Transport-Security').includes('includeSubDomains'));
  assert.ok(headerMap.has('Content-Security-Policy'));
  const csp = headerMap.get('Content-Security-Policy');
  assert.equal(csp.includes("'unsafe-inline'"), false, 'CSP must not allow unsafe-inline');
  assert.equal(csp.includes("'unsafe-eval'"), false, 'CSP must not allow unsafe-eval');
  assert.ok(csp.includes("frame-ancestors 'none'"));
  assert.ok(csp.includes("object-src 'none'"));
  assert.ok(csp.includes('upgrade-insecure-requests'));
  assert.equal(headerMap.get('X-Frame-Options'), 'DENY');
  assert.equal(headerMap.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(headerMap.get('Cross-Origin-Opener-Policy'), 'same-origin');
});

test('all 5 multi-page components, full synced docs catalog, and SEO files exist', () => {
  const required = [
    'src/pages/HomePage.tsx',
    'src/pages/ArchitecturePage.tsx',
    'src/pages/ScanPage.tsx',
    'src/pages/DocsPage.tsx',
    'src/pages/RulesPage.tsx',
    'src/components/ArchitectureTree.tsx',
    'src/components/MarkdownView.tsx',
    'src/lib/githubScanner.ts',
    'src/data/rulesData.ts',
    'src/data/rulesData.json',
    'src/data/docsCatalog.ts',
    'src/data/docsIndex.json',
    'public/sitemap.xml',
    'public/robots.txt',
    'public/og-image.png',
    'public/logo-ks.png',
  ];
  for (const rel of required) {
    assert.ok(fs.existsSync(path.join(siteRoot, rel)), `Missing required site file: ${rel}`);
  }

  const docsIndex = JSON.parse(fs.readFileSync(path.join(siteRoot, 'src/data/docsIndex.json'), 'utf8'));
  assert.ok(Array.isArray(docsIndex) && docsIndex.length >= 100, `Expected full docs catalog, got ${docsIndex.length}`);
  for (const doc of docsIndex.slice(0, 15)) {
    assert.ok(
      fs.existsSync(path.join(siteRoot, 'public/docs-content', `${doc.slug}.md`)),
      `Missing synced markdown file for ${doc.slug}`
    );
  }

  const indexHtml = fs.readFileSync(path.join(siteRoot, 'index.html'), 'utf8');
  assert.ok(indexHtml.includes('rel="canonical"'));
  assert.ok(indexHtml.includes('property="og:image"'));
  assert.ok(indexHtml.includes('application/ld+json'));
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

test('web scanner checks deployment header configs and form inputs include id and name', () => {
  const scannerSrc = fs.readFileSync(path.join(siteRoot, 'src/lib/githubScanner.ts'), 'utf8');
  assert.ok(scannerSrc.includes('KLY-CSP-001'));
  assert.ok(scannerSrc.includes('KLY-HDR-001'));
  assert.ok(scannerSrc.includes('vercel\\.json'));

  for (const page of ['src/pages/ScanPage.tsx', 'src/pages/RulesPage.tsx', 'src/pages/DocsPage.tsx']) {
    const src = fs.readFileSync(path.join(siteRoot, page), 'utf8');
    assert.ok(/<input[\s\S]*?\bid=/.test(src), `Missing id on <input> in ${page}`);
    assert.ok(/<input[\s\S]*?\bname=/.test(src), `Missing name on <input> in ${page}`);
  }
});
