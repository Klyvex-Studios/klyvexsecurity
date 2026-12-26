// SPDX-License-Identifier: MPL-2.0
import rawDocs from './docsIndex.json';

export interface DocEntry {
  slug: string;
  title: string;
  category: string;
  sourcePath: string;
  summary: string;
  headings: string[];
  wordCount: number;
}

export const DOCS_CATALOG: DocEntry[] = rawDocs as DocEntry[];

export const DOC_CATEGORIES: string[] = Array.from(
  new Set(DOCS_CATALOG.map((d) => d.category))
);

export function findDocBySlug(slug: string): DocEntry | undefined {
  return DOCS_CATALOG.find((d) => d.slug === slug);
}

export function findDocBySourcePath(relPath: string): DocEntry | undefined {
  const norm = relPath.replace(/^\.?\//, '').toLowerCase();
  return DOCS_CATALOG.find((d) => d.sourcePath.toLowerCase() === norm);
}
