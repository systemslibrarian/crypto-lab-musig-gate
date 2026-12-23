import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/**
 * The Further reading list lives in src/reading.json. scripts/reading-sync.mjs writes it into two places:
 * the static section in index.html (so it reads without JavaScript) and the README. These tests fail when
 * an entry breaks the lab's rules or either copy drifts; `npm run reading:write` rewrites both from the data.
 *
 * Each entry's label names the exhibits (tab names) that draw on the paper, and its note has one
 * "Exhibit: why" part per exhibit, in the same order.
 */

interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly note: string;
}

const root = resolve(__dirname, '..');
const records = JSON.parse(readFileSync(resolve(root, 'src/reading.json'), 'utf8')) as ReadingRecord[];
const html = readFileSync(resolve(root, 'index.html'), 'utf8');
const exhibitsOf = (record: ReadingRecord): string[] => record.label.split(', ');
// Each tab is a cell of the exhibit strip: an aria-hidden two-digit number, then the exhibit's name.
const tabNames = new Set(
  [
    ...html.matchAll(
      /data-panel="([a-z]+)"[^>]*><span class="exhibit-strip-num" aria-hidden="true">\d{2}<\/span> ([^<]+)<\/button>/g,
    ),
  ].map((m) => m[2]),
);

const START = '<!-- BEGIN GENERATED FURTHER READING -->';
const END = '<!-- END GENERATED FURTHER READING -->';
function between(text: string): string {
  const a = text.indexOf(START);
  const b = text.indexOf(END);
  if (a < 0 || b < a) throw new Error(`markers ${START} … ${END} not found`);
  return text.slice(a + START.length, b);
}
const escape = (value: string): string =>
  value.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

describe('Further reading data', () => {
  it('cites papers only from exhibits that are tabs on the page, with a note for each', () => {
    expect(tabNames.size).toBeGreaterThanOrEqual(5);
    for (const record of records) {
      const names = exhibitsOf(record);
      expect(record.note.startsWith(`${names[0]}: `), record.label).toBe(true);
      let from = 0;
      names.forEach((name, i) => {
        expect(tabNames, `${record.doi} names ${name}`).toContain(name);
        const start = record.note.indexOf(`${name}: `, from);
        expect(start, `${record.doi}: no note for ${name}`).toBeGreaterThanOrEqual(0);
        const next = i + 1 < names.length ? record.note.indexOf(`${names[i + 1]}: `, start) : record.note.length;
        expect(record.note.slice(start + name.length + 2, next).trim().length).toBeGreaterThan(40);
        from = start + 1;
      });
    }
  });

  it('lists every paper once, and every paper names at least one exhibit', () => {
    expect(records.length).toBeGreaterThan(0);
    const dois = records.map((r) => r.doi?.toLowerCase());
    expect(new Set(dois).size).toBe(records.length);
    for (const record of records) expect(exhibitsOf(record).length).toBeGreaterThanOrEqual(1);
  });

  it('gives every paper a DOI, a catalog ID and a check date', () => {
    for (const record of records) {
      expect(record.doi).toMatch(/^10\.\d{4,9}\/\S+$/);
      expect(record.catalogId).toMatch(/^(CL\d+|EP\d{4}-\d{4})$/);
      expect(record.checkedUtc).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    }
  });
});

describe('Further reading copies', () => {
  it('index.html and the README carry the generated list', () => {
    expect(() => execFileSync('node', [resolve(root, 'scripts/reading-sync.mjs'), 'check'], { stdio: 'pipe' })).not.toThrow();
    const section = between(html);
    const readme = between(readFileSync(resolve(root, 'README.md'), 'utf8'));
    for (const record of records) {
      expect(section).toContain(escape(record.citation));
      expect(readme).toContain(record.citation);
    }
  });

  it('every link in the section is a DOI resolver link', () => {
    const hrefs = [...between(html).matchAll(/href="([^"]+)"/g)].map((m) => m[1]);
    expect(hrefs).toHaveLength(records.length);
    for (const h of hrefs) expect(h).toMatch(/^https:\/\/doi\.org\/10\./);
  });
});
