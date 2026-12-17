import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { READING_DATA, readingEntries, readingMarkdown, renderReadingSection } from './reading';

/**
 * The Further reading list is generated from src/reading.ts into two places: the static
 * section in index.html (so it reads without JavaScript) and the README. These tests
 * fail when either copy drifts. UPDATE_READING=1 rewrites both from the data.
 */

const root = resolve(__dirname, '..');
const HTML_START = '<!-- reading:start (generated from src/reading.ts — do not edit by hand) -->';
const HTML_END = '<!-- reading:end -->';
const MD_START = '<!-- reading:start (generated from src/reading.ts — do not edit by hand) -->';
const MD_END = '<!-- reading:end -->';

function between(text: string, start: string, end: string): string {
  const a = text.indexOf(start);
  const b = text.indexOf(end);
  if (a < 0 || b < a) throw new Error(`markers ${start} … ${end} not found`);
  return text.slice(a + start.length, b).trim();
}

function replaceBetween(text: string, start: string, end: string, body: string, indent = ''): string {
  const a = text.indexOf(start);
  const b = text.indexOf(end);
  if (a < 0 || b < a) throw new Error(`markers ${start} … ${end} not found`);
  const lines = body.split('\n').map((line) => (line ? indent + line : line));
  return `${text.slice(0, a + start.length)}\n${lines.join('\n')}\n${indent}${text.slice(b)}`;
}

if (process.env.UPDATE_READING === '1') {
  const htmlPath = resolve(root, 'index.html');
  writeFileSync(htmlPath, replaceBetween(readFileSync(htmlPath, 'utf8'), HTML_START, HTML_END, renderReadingSection(), '        '));
  const mdPath = resolve(root, 'README.md');
  writeFileSync(mdPath, replaceBetween(readFileSync(mdPath, 'utf8'), MD_START, MD_END, readingMarkdown().trimEnd()));
}

describe('Further reading data', () => {
  it('cites only papers that exist, from exhibits that have labels', () => {
    for (const [exhibit, entries] of Object.entries(READING_DATA.exhibits)) {
      expect(READING_DATA.labels).toHaveProperty(exhibit);
      for (const { paper, why } of entries) {
        expect(READING_DATA.papers, `${exhibit} cites ${paper}`).toHaveProperty(paper);
        expect(why.length).toBeGreaterThan(40);
      }
    }
  });

  it('lists every paper at least once, and nothing it does not teach from', () => {
    const used = new Set(Object.values(READING_DATA.exhibits).flatMap((entries) => entries.map((e) => e.paper)));
    expect([...used].sort()).toEqual(Object.keys(READING_DATA.papers).sort());
    expect(readingEntries(READING_DATA)).toHaveLength(Object.keys(READING_DATA.papers).length);
  });

  it('gives every paper a DOI, a catalog ID and a Crossref check date', () => {
    for (const paper of Object.values(READING_DATA.papers)) {
      expect(paper.doi).toMatch(/^10\.\d{4,9}\/\S+$/);
      expect(paper.library).toMatch(/^(CL\d+|EP\d{4}-\d{4})$/);
      expect(paper.checkedUtc).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    }
  });

  it('labels exhibits with the exact tab names on the page', () => {
    const html = readFileSync(resolve(root, 'index.html'), 'utf8');
    for (const [key, label] of Object.entries(READING_DATA.labels)) {
      expect(html).toContain(`data-panel="${key}"`);
      expect(html).toMatch(new RegExp(`data-panel="${key}"[^>]*>${label}</button>`));
    }
  });
});

describe('Further reading copies', () => {
  it('index.html carries the generated section', () => {
    const html = readFileSync(resolve(root, 'index.html'), 'utf8');
    const actual = between(html, HTML_START, HTML_END).split('\n').map((l) => l.trim()).join('\n');
    expect(actual).toBe(renderReadingSection());
  });

  it('README carries the generated list', () => {
    const md = readFileSync(resolve(root, 'README.md'), 'utf8');
    expect(between(md, MD_START, MD_END)).toBe(readingMarkdown().trimEnd());
  });

  it('every link in the section is a DOI resolver link', () => {
    const hrefs = [...renderReadingSection().matchAll(/href="([^"]+)"/g)].map((m) => m[1]);
    expect(hrefs).toHaveLength(Object.keys(READING_DATA.papers).length);
    for (const h of hrefs) expect(h).toMatch(/^https:\/\/doi\.org\/10\./);
  });
});
