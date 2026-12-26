// SPDX-License-Identifier: MPL-2.0
import React from 'react';
import { CodeBlock } from './CodeBlock';
import { findDocBySourcePath } from '../data/docsCatalog';

interface MarkdownViewProps {
  markdown: string;
  onOpenDocSlug?: (slug: string) => void;
}

function renderInline(
  text: string,
  keyPrefix: string,
  onOpenDocSlug?: (slug: string) => void
): React.ReactNode[] {
  const nodes: React.ReactNode[] = [];
  const tokenRe =
    /(`[^`]+`|\*\*[^*]+\*\*|__[^_]+__|\[([^\]]+)\]\(([^)]+)\)|\*[^*\n]+\*)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let idx = 0;

  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    const key = `${keyPrefix}-${idx++}`;

    if (token.startsWith('`') && token.endsWith('`')) {
      nodes.push(
        <code key={key} className="md-inline-code">
          {token.slice(1, -1)}
        </code>
      );
    } else if (
      (token.startsWith('**') && token.endsWith('**')) ||
      (token.startsWith('__') && token.endsWith('__'))
    ) {
      nodes.push(<strong key={key}>{token.slice(2, -2)}</strong>);
    } else if (token.startsWith('*') && token.endsWith('*')) {
      nodes.push(<em key={key}>{token.slice(1, -1)}</em>);
    } else if (token.startsWith('[')) {
      const label = match[2];
      const href = match[3].trim();
      const isSafeExternal = /^https?:\/\//i.test(href);
      const docMatch = !isSafeExternal && href.endsWith('.md') ? findDocBySourcePath(href) : undefined;

      if (docMatch && onOpenDocSlug) {
        nodes.push(
          <a
            key={key}
            href={`/docs/${docMatch.slug}`}
            className="md-link"
            onClick={(e) => {
              e.preventDefault();
              onOpenDocSlug(docMatch.slug);
            }}
          >
            {label}
          </a>
        );
      } else if (isSafeExternal) {
        nodes.push(
          <a
            key={key}
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            className="md-link"
          >
            {label}
          </a>
        );
      } else {
        nodes.push(
          <span key={key} className="md-link-muted">
            {label}
          </span>
        );
      }
    }

    lastIndex = match.index + token.length;
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }
  return nodes;
}

function splitTableRow(row: string): string[] {
  return row
    .trim()
    .replace(/^\|/, '')
    .replace(/\|$/, '')
    .split('|')
    .map((cell) => cell.trim());
}

export const MarkdownView: React.FC<MarkdownViewProps> = ({ markdown, onOpenDocSlug }) => {
  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  const blocks: React.ReactNode[] = [];
  let i = 0;
  let blockKey = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // Fenced code block
    if (trimmed.startsWith('```')) {
      const lang = trimmed.slice(3).trim() || 'code';
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i += 1;
      }
      i += 1;
      blocks.push(
        <div key={`code-${blockKey++}`} className="md-code-wrap">
          <CodeBlock label={lang} code={codeLines.join('\n')} />
        </div>
      );
      continue;
    }

    // Horizontal rule
    if (/^(?:---|\*\*\*|___)\s*$/.test(trimmed)) {
      blocks.push(<hr key={`hr-${blockKey++}`} className="md-hr" />);
      i += 1;
      continue;
    }

    // Headings
    const hMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (hMatch) {
      const depth = hMatch[1].length;
      const content = renderInline(hMatch[2], `h-${blockKey}`, onOpenDocSlug);
      const k = `h-${blockKey++}`;
      if (depth === 1) blocks.push(<h1 key={k} className="md-h1">{content}</h1>);
      else if (depth === 2) blocks.push(<h2 key={k} className="md-h2">{content}</h2>);
      else if (depth === 3) blocks.push(<h3 key={k} className="md-h3">{content}</h3>);
      else blocks.push(<h4 key={k} className="md-h4">{content}</h4>);
      i += 1;
      continue;
    }

    // GFM Table
    if (
      trimmed.includes('|') &&
      i + 1 < lines.length &&
      /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])
    ) {
      const headers = splitTableRow(trimmed);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim().includes('|') && lines[i].trim() !== '') {
        rows.push(splitTableRow(lines[i]));
        i += 1;
      }
      const k = `tbl-${blockKey++}`;
      blocks.push(
        <div key={k} className="table-scroll md-table-wrap">
          <table className="doc-table">
            <thead>
              <tr>
                {headers.map((h, hi) => (
                  <th key={`${k}-th-${hi}`}>{renderInline(h, `${k}-th-${hi}`, onOpenDocSlug)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, ri) => (
                <tr key={`${k}-tr-${ri}`}>
                  {headers.map((_, ci) => (
                    <td key={`${k}-td-${ri}-${ci}`}>
                      {renderInline(r[ci] || '', `${k}-td-${ri}-${ci}`, onOpenDocSlug)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
      continue;
    }

    // Blockquote
    if (trimmed.startsWith('>')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        quoteLines.push(lines[i].trim().replace(/^>\s?/, ''));
        i += 1;
      }
      const k = `bq-${blockKey++}`;
      blocks.push(
        <blockquote key={k} className="md-blockquote">
          {quoteLines.map((ql, qi) => (
            <p key={`${k}-${qi}`}>{renderInline(ql, `${k}-${qi}`, onOpenDocSlug)}</p>
          ))}
        </blockquote>
      );
      continue;
    }

    // Unordered list
    if (/^[-*+]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*+]\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^[-*+]\s+/, ''));
        i += 1;
      }
      const k = `ul-${blockKey++}`;
      blocks.push(
        <ul key={k} className="md-list">
          {items.map((item, ii) => (
            <li key={`${k}-${ii}`}>{renderInline(item, `${k}-${ii}`, onOpenDocSlug)}</li>
          ))}
        </ul>
      );
      continue;
    }

    // Ordered list
    if (/^\d+\.\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^\d+\.\s+/, ''));
        i += 1;
      }
      const k = `ol-${blockKey++}`;
      blocks.push(
        <ol key={k} className="md-list">
          {items.map((item, ii) => (
            <li key={`${k}-${ii}`}>{renderInline(item, `${k}-${ii}`, onOpenDocSlug)}</li>
          ))}
        </ol>
      );
      continue;
    }

    // Paragraph
    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      !lines[i].trim().startsWith('#') &&
      !lines[i].trim().startsWith('```') &&
      !lines[i].trim().startsWith('>') &&
      !/^[-*+]\s+/.test(lines[i].trim()) &&
      !/^\d+\.\s+/.test(lines[i].trim()) &&
      !/^(?:---|\*\*\*|___)\s*$/.test(lines[i].trim())
    ) {
      paraLines.push(lines[i].trim());
      i += 1;
    }
    const k = `p-${blockKey++}`;
    blocks.push(
      <p key={k} className="md-p">
        {renderInline(paraLines.join(' '), k, onOpenDocSlug)}
      </p>
    );
  }

  return <article className="md-article">{blocks}</article>;
};
