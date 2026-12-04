import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

const read = (rel: string) => readFileSync(resolve(process.cwd(), rel), 'utf8');

/*
 * jsdom applies no cascade and no media queries, so these rules cannot be
 * asserted through rendered computed styles. Read the stylesheets instead:
 * each rule here carries a user-visible fix that a refactor could silently
 * drop (the tint rules have their own behavioural test in clients-row-tint).
 */

describe('responsive CSS fixes', () => {
  it('sticks the mobile search/filter bar below the fixed drawer handle (#7085)', () => {
    const css = read('src/pages/clients/ClientsPage.css');
    expect(css).toMatch(/\.filter-bar\.mobile\s*\{[^}]*position:\s*sticky/);
    expect(css).toMatch(/\.filter-bar\.mobile\s*\{[^}]*top:\s*\d+px/);
  });

  it('keeps the client form footer on screen inside a phone (af917bc0)', () => {
    const css = read('src/pages/clients/ClientFormModal.css');
    const block = css.match(/@media \(max-width:\s*576px\)\s*\{[\s\S]*\}/);
    expect(block).not.toBeNull();
    const rule = block?.[0] ?? '';
    expect(rule).toMatch(/\.client-form-modal \.ant-modal-footer\s*\{[^}]*position:\s*sticky/);
    expect(rule).toMatch(/safe-area-inset-bottom/);
  });

  it('reserves the scrollbar gutter in dialog scroll containers (#6981)', () => {
    const css = read('src/styles/page-shell.css');
    expect(css).toMatch(/\.ant-modal-wrap\s*\{[^}]*scrollbar-gutter:\s*stable/);
  });
});
