// SPDX-License-Identifier: MPL-2.0
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(siteRoot, '..');
const outContentDir = path.join(siteRoot, 'public', 'docs-content');
const outIndexPath = path.join(siteRoot, 'src', 'data', 'docsIndex.json');
const outSitemapPath = path.join(siteRoot, 'public', 'sitemap.xml');

const FEATURED_ORDER = [
  'README.md',
  'AGENTS.md',
  'docs/ARCHITECTURE.md',
  'docs/VULNERABILITY_DOS_AND_DONTS.md',
  'docs/rules/V0_1_RULE_PACK.md',
  'docs/RELEASE_PROCESS.md',
  'SECURITY.md',
  'CONTRIBUTING.md',
  'docs/VALIDATION_CURRENT.md',
  'docs/VALIDATION_AND_FP_REPORT.md',
  'docs/PHP_NODE_PARITY_REPORT.md',
  'docs/SUCCESS_CRITERIA.md',
];

function walkMd(dir, relPrefix = '') {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      results.push(...walkMd(full, rel));
    } else if (entry.isFile() && entry.name.toLowerCase().endsWith('.md')) {
      results.push({ full, rel });
    }
  }
  return results;
}

function makeSlug(relPath) {
  return relPath
    .replace(/^docs\//i, '')
    .replace(/\.md$/i, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

function extractMeta(markdown, relPath) {
  const lines = markdown.split(/\r?\n/);
  let title = '';
  const headings = [];
  let summary = '';
  let inCode = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (line.startsWith('```')) {
      inCode = !inCode;
      continue;
    }
    if (inCode) continue;

    const hMatch = /^(#{1,3})\s+(.+)$/.exec(line);
    if (hMatch) {
      const text = hMatch[2].replace(/[`*_~[\]]/g, '').trim();
      if (!title && hMatch[1] === '#') {
        title = text;
      } else if (headings.length < 12) {
        headings.push(text);
      }
      continue;
    }

    if (
      !summary &&
      line.length > 24 &&
      !line.startsWith('>') &&
      !line.startsWith('|') &&
      !line.startsWith('![') &&
      !line.startsWith('<') &&
      !line.startsWith('---')
    ) {
      summary = line
        .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
        .replace(/[`*_~]/g, '')
        .slice(0, 175);
    }
  }

  if (!title) {
    title = path
      .basename(relPath, '.md')
      .replace(/[_-]+/g, ' ')
      .replace(/\b\w/g, (c) => c.toUpperCase());
  }

  const wordCount = markdown.trim().split(/\s+/).filter(Boolean).length;
  return { title, headings, summary: summary || `Documentation for ${title}.`, wordCount };
}

function classifyDoc(relPath) {
  if (FEATURED_ORDER.includes(relPath)) return 'Start Here & Core Guides';
  if (/^docs\/CODEGUARD_.*ACCEPTANCE\.md$/i.test(relPath)) return 'CodeGuard Acceptance Specs';
  if (/^docs\/CODEGUARD_/i.test(relPath)) return 'CodeGuard Technical Specs';
  return 'Architecture, Security & Reports';
}

const rootMds = fs
  .readdirSync(repoRoot, { withFileTypes: true })
  .filter((e) => e.isFile() && e.name.toLowerCase().endsWith('.md'))
  .map((e) => ({ full: path.join(repoRoot, e.name), rel: e.name }));

const docsMds = walkMd(path.join(repoRoot, 'docs'), 'docs');
const allFiles = [...rootMds, ...docsMds];

fs.rmSync(outContentDir, { recursive: true, force: true });
fs.mkdirSync(outContentDir, { recursive: true });

const seenSlugs = new Set();
const catalog = [];

for (const item of allFiles) {
  let slug = makeSlug(item.rel);
  if (seenSlugs.has(slug)) {
    let idx = 2;
    while (seenSlugs.has(`${slug}-${idx}`)) idx += 1;
    slug = `${slug}-${idx}`;
  }
  seenSlugs.add(slug);

  const raw = fs.readFileSync(item.full, 'utf8');
  const meta = extractMeta(raw, item.rel);
  const category = classifyDoc(item.rel);
  const featuredRank = FEATURED_ORDER.indexOf(item.rel);

  fs.writeFileSync(path.join(outContentDir, `${slug}.md`), raw, 'utf8');

  catalog.push({
    slug,
    title: meta.title,
    category,
    sourcePath: item.rel,
    summary: meta.summary,
    headings: meta.headings,
    wordCount: meta.wordCount,
    featuredRank: featuredRank >= 0 ? featuredRank : 999,
  });
}

const CATEGORY_ORDER = [
  'Start Here & Core Guides',
  'Architecture, Security & Reports',
  'CodeGuard Technical Specs',
  'CodeGuard Acceptance Specs',
];

catalog.sort((a, b) => {
  const ca = CATEGORY_ORDER.indexOf(a.category);
  const cb = CATEGORY_ORDER.indexOf(b.category);
  if (ca !== cb) return ca - cb;
  if (a.featuredRank !== b.featuredRank) return a.featuredRank - b.featuredRank;
  return a.title.localeCompare(b.title);
});

const cleanedCatalog = catalog.map(({ featuredRank: _rank, ...rest }) => rest);
fs.writeFileSync(outIndexPath, JSON.stringify(cleanedCatalog, null, 2) + '\n', 'utf8');

// Regenerate sitemap.xml with core routes + featured core doc routes
const today = '2026-12-26';
const sitemapEntries = [
  { loc: 'https://security.klyvex-studios.tech/', priority: '1.0' },
  { loc: 'https://security.klyvex-studios.tech/architecture', priority: '0.9' },
  { loc: 'https://security.klyvex-studios.tech/scan', priority: '0.9' },
  { loc: 'https://security.klyvex-studios.tech/docs', priority: '0.9' },
  { loc: 'https://security.klyvex-studios.tech/rules', priority: '0.85' },
  ...cleanedCatalog
    .filter((d) => d.category === 'Start Here & Core Guides' || d.category === 'Architecture, Security & Reports')
    .map((d) => ({
      loc: `https://security.klyvex-studios.tech/docs/${d.slug}`,
      priority: d.category === 'Start Here & Core Guides' ? '0.8' : '0.7',
    })),
];

const sitemapXml =
  '<?xml version="1.0" encoding="UTF-8"?>\n' +
  '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
  sitemapEntries
    .map(
      (e) =>
        `  <url>\n    <loc>${e.loc}</loc>\n    <lastmod>${today}</lastmod>\n    <changefreq>weekly</changefreq>\n    <priority>${e.priority}</priority>\n  </url>`
    )
    .join('\n') +
  '\n</urlset>\n';

fs.writeFileSync(outSitemapPath, sitemapXml, 'utf8');

const counts = {};
for (const d of cleanedCatalog) counts[d.category] = (counts[d.category] || 0) + 1;
console.log('SYNCED_DOCS:', cleanedCatalog.length, 'SITEMAP_URLS:', sitemapEntries.length, counts);
