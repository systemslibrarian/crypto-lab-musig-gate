import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const program = (path: string): string =>
  readFileSync(new URL(`../python/${path}`, import.meta.url), 'utf8');

/* ---------- This lab ---------- */

const LAB = {
  kind: 'Forge',
  level: 'Intermediate',
  kit: 'musig-gate-python-kit.zip',
  reading: '#further-reading',
  readingItems: 5,
  define: 'def forge(oracle) -> tuple[bytes, bytes]:',
  /** Programs that break a rule of the game, and words the error must contain. */
  misuse: [
    { body: 'return oracle.info("please")["message"]', says: /nothing between the parentheses/ },
    { body: 'return [oracle.info() for _ in range(9)][0]["message"]', says: /at most 8 calls/ },
    { body: 'return 7', says: /must return two bytes values: your public key \(33 bytes\), then the signature \(64 bytes\)/ },
    { body: 'return oracle.info()["message"], bytes(64)', says: /your public key must be exactly 33 bytes .* but it has 32 bytes/ },
    { body: 'return oracle.info()["honest_keys"][0], bytes(63)', says: /the signature must be exactly 64 bytes .* but it has 63 bytes/ },
    { body: 'return oracle.info()["honest_keys"][0].hex(), bytes(64)', says: /must return tuple\[bytes, bytes\]/ },
    { body: 'return 2 ** 300', says: /too large to send/ },
  ],
};

const SOLUTION = program('solutions/rogue_key.py');
const SUBTRACTION = 'rogue = add(mul(t), neg(honest_sum))';
if (!SOLUTION.includes(SUBTRACTION)) throw new Error(`the control cannot be made: the solution no longer contains ${SUBTRACTION}`);

/**
 * The control publishes t·G and subtracts nothing, so the naive aggregate key is P_1 + P_2 + t·G.
 * Its signature under t verifies there only if P_1 + P_2 is the point at infinity, which happens
 * with probability about 1/n per game, so it wins none of 10 games.
 */
const EXERCISES = [
  {
    id: 'musig-rogue-key',
    starter: program('starters/rogue_key.py'),
    solution: SOLUTION,
    control: SOLUTION.replace(SUBTRACTION, 'rogue = mul(t)'),
    controlSays: 'The naive verifier refused this signature',
  },
];

test.describe('Python Challenge, this lab', () => {
  test.describe.configure({ timeout: 180_000 });

  /** Distance in pixels from the bottom of the sticky site header to the top of the panel. */
  const belowHeader = (page: Page): Promise<number> => page.evaluate(() =>
    document.querySelector('#challenge')!.getBoundingClientRect().top
      - document.querySelector('.cl-topbar')!.getBoundingClientRect().bottom);

  test('a won game says that BIP-327 refused the same signature, and the control differs from the solution', async ({ page }) => {
    expect(EXERCISES[0]!.control).not.toBe(SOLUTION);
    await page.goto('./#challenge');
    expect(await wins(page, SOLUTION, 10)).toBe(10);
    await expect(page.locator('#student-trial')).toContainText('Rogue key accepted: you signed alone for the group');
    await expect(page.locator('#student-trial')).toContainText('Under BIP-327 the same three keys give a different aggregate key, and the same signature was refused there');
    await expect(page.locator('#student-reference-values')).toHaveText('Every fresh game is won: 100% success.');
  });

  test('the quick reference names this lab’s return shape', async ({ page }) => {
    await page.goto('./#challenge');
    const reference = page.locator('#student-python-reference');
    await reference.locator('summary').click();
    await expect(reference).toContainText('forge returns your public key (33 bytes) and your signature (64 bytes) as two bytes values: return rogue_key, signature');
    await expect(reference).not.toContainText('return m, t');
  });

  test('the Challenge is the last tab, arrow keys reach it, and a change of tab keeps the program', async ({ page }) => {
    await page.goto('.');
    // By name: the tab's text begins with its strip number, which is aria-hidden.
    await expect(page.locator('[role="tab"]').last()).toHaveAccessibleName('Challenge');
    await expect(page.locator('#panel-challenge')).toBeHidden();
    await expect(page.locator('#challenge')).toBeEmpty();
    await page.locator('#tab-session').focus();
    await page.keyboard.press('End');
    await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#tab-challenge')).toBeFocused();
    await expect(page).toHaveURL(/#challenge$/);
    await page.locator('#student-code').fill('# my own program');
    await page.locator('#tab-challenge').focus();
    await page.keyboard.press('ArrowRight');
    await expect(page.locator('#tab-session')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#panel-challenge')).toBeHidden();
    expect(new URL(page.url()).hash).toBe('');
    await page.keyboard.press('ArrowLeft');
    await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#student-code')).toHaveValue('# my own program');
    // The tour's "Start over" redraws the exhibits, never the Challenge.
    await page.locator('#tour-invite button', { hasText: 'Start the guided tour' }).click();
    await page.locator('#tour-bar button', { hasText: 'Start over' }).click();
    await page.locator('#tab-challenge').click();
    await expect(page.locator('#student-code')).toHaveValue('# my own program');
  });

  test('a Challenge link and a shared-program link both show the panel’s title below the site header', async ({ page, context }) => {
    await page.goto('./#challenge');
    await expect(page.locator('#student-code')).toBeVisible();
    await expect.poll(() => belowHeader(page)).toBeLessThan(40);
    expect(await belowHeader(page)).toBeGreaterThanOrEqual(0);

    await page.locator('#student-share').click();
    const shared = await context.newPage();
    await shared.goto(await page.locator('#student-share-link').inputValue());
    await expect(shared.locator('#student-share-status')).toContainText('Loaded a shared program');
    await expect(shared.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expect.poll(() => belowHeader(shared)).toBeLessThan(40);
    expect(await belowHeader(shared)).toBeGreaterThanOrEqual(0);
  });
});

/* ---------- The same in every lab ---------- */

const FIRST = EXERCISES[0]!;
const RUNTIME = { timeout: 120_000 };

/** Start a run and wait for that run, not an earlier one, to finish. */
async function run(page: Page, source: string, trials = 10): Promise<string> {
  const state = page.locator('#student-state');
  const previous = await state.getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(state).not.toHaveAttribute('data-run-id', previous ?? '', RUNTIME);
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, RUNTIME);
  return (await state.getAttribute('data-state'))!;
}

async function wins(page: Page, source: string, trials = 10): Promise<number> {
  const state = await run(page, source, trials);
  expect(state, await page.locator('#student-state').innerText()).toBe('complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectError(page: Page, source: string, says: string | RegExp): Promise<void> {
  expect(await run(page, source)).toBe('error');
  await expect(page.locator('#student-state')).toContainText(says);
  await expect(page.locator('#student-wins')).toHaveText('0');
}

test.describe('Python Challenge', () => {
  test.describe.configure({ timeout: 180_000 });

  test('the panel has the shared layout and loads no Python before the first run', async ({ page }) => {
    const runtimeRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) runtimeRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.locator('.challenge-callout a').click();
    await expect(page).toHaveURL(/#challenge$/);
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('#challenge h2').first()).toBeInViewport();
    await expect(page.locator('.challenge-kind')).toHaveText(LAB.kind);
    await expect(page.locator('.challenge-level')).toHaveText(LAB.level);
    // The panel stands after every exhibit and before the page's footer and its reading list.
    expect(await page.evaluate((reading) => {
      const panel = document.querySelector('#challenge')!;
      const before = (selector: string) =>
        Boolean(panel.compareDocumentPosition(document.querySelector(selector)!) & Node.DOCUMENT_POSITION_FOLLOWING);
      return { count: document.querySelectorAll('#challenge').length, footer: before('footer'), reading: before(reading) };
    }, LAB.reading)).toEqual({ count: 1, footer: true, reading: true });
    // The reading list keeps every entry that it had. Later additions are welcome.
    expect(await page.locator(`${LAB.reading} li`).count()).toBeGreaterThanOrEqual(LAB.readingItems);
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    expect(
      await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
        nodes.map((node) => (node as HTMLElement).dataset.challengePart),
      ),
    ).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);

    for (const exercise of EXERCISES) {
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      await expect(page.locator('#student-code')).toHaveValue(exercise.starter);
      expect(exercise.starter).toContain(LAB.define);
    }
    const kit = page.locator('#student-python-kit a');
    await expect(kit).toHaveAttribute('href', LAB.kit);
    const file = await page.request.get(new URL(LAB.kit, page.url()).href);
    expect(file.status()).toBe(200);
    expect((await file.body()).subarray(0, 2).toString()).toBe('PK');
    expect(runtimeRequests).toEqual([]);
  });

  test('earlier Challenge links open the same panel', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toBeInViewport();
    }
    await page.evaluate(() => { location.hash = '#attack-challenge'; });
    await expect(page).toHaveURL(/#challenge$/);
  });

  for (const exercise of EXERCISES) {
    test(`${exercise.id}: the solution wins every game, the starter and the control win none`, async ({ page }) => {
      await page.goto('./#challenge');
      if (EXERCISES.length > 1) await page.locator('#student-exercise').selectOption(exercise.id);
      expect(await wins(page, exercise.starter)).toBe(0);
      expect(await wins(page, exercise.control)).toBe(0);
      await expect(page.locator('#student-trial')).toContainText(exercise.controlSays);
      expect(await wins(page, exercise.solution)).toBe(10);
      await expect(page.locator('#student-success')).toHaveText(/100/);

      // The solution on the page is the program that was just measured.
      await page.locator('#student-worked summary').click();
      await expect(page.locator('#student-worked-code')).toHaveText(exercise.solution);
      await page.locator('#student-load-worked').click();
      await expect(page.locator('#student-code')).toHaveValue(exercise.solution);
    });
  }

  test('a result stays until the program really changes, and every run is new', async ({ page }) => {
    await page.goto('./#challenge');
    const state = page.locator('#student-state');
    expect(await wins(page, FIRST.solution)).toBe(10);
    const first = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(state).toHaveAttribute('data-state', 'complete');
    await expect(state).toHaveAttribute('data-run-id', first);

    await page.locator('#student-code').fill(`${FIRST.solution}\n# a real change\n`);
    await expect(state).toHaveAttribute('data-state', 'retired');
    await expect(state).toContainText('Run again');

    await page.locator('#student-run').click();
    await expect(state).not.toHaveAttribute('data-run-id', first);
    const second = (await state.getAttribute('data-run-id'))!;
    await page.locator('#student-run').dispatchEvent('click');
    await expect(state).toHaveAttribute('data-state', 'complete', RUNTIME);
    await expect(state).toHaveAttribute('data-run-id', second);
  });

  test('breaking a rule of the game is an error, never a win, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    for (const { body, says } of LAB.misuse) {
      await expectError(page, `${LAB.define}\n    ${body}\n`, says);
    }
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('exceptions, missing answers and endless loops are named, and the next run is clean', async ({ page }) => {
    await page.goto('./#challenge');
    await expectError(page, `${LAB.define}\n    raise RuntimeError("student marker")\n`, 'student marker');
    await expectError(page, `${LAB.define}\n    pass\n`, 'finished without returning anything');
    await expectError(page, `${LAB.define}\n    while True:\n        pass\n`, 'exceeded its 4000 ms time limit');
    expect(await wins(page, FIRST.solution)).toBe(10);
  });

  test('when Python cannot load, the page says so and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await expectError(page, FIRST.solution, 'Python could not be loaded');
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('shared links carry the program without running it, and bad links are refused', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(FIRST.control);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').evaluate((node) =>
      (node as HTMLInputElement).value || (node as HTMLAnchorElement).href || node.textContent || '',
    );
    expect(link).toContain('#share=');

    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${FIRST.control}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    for (const [url, opened] of [[link, true], [`${page.url().split('#')[0]}#share=not-really-base64!!`, false]] as const) {
      const other = await context.newPage();
      const requested: string[] = [];
      other.on('request', (request) => requested.push(request.url()));
      await other.goto(url);
      if (opened) await expect(other.locator('#student-code')).toHaveValue(FIRST.control);
      else await expect(other.locator('#student-share-status')).toContainText('damaged');
      await expect(other.locator('#student-completed')).toHaveText('0');
      expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
      await other.close();
    }
  });

  for (const [name, width] of [['desktop', 1280], ['phone', 380], ['small phone', 320]] as const) {
    test(`the finished panel passes axe and fits a ${name} screen`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      expect(await wins(page, FIRST.solution)).toBe(10);
      await page.locator('#student-worked summary').click();
      const results = await new AxeBuilder({ page }).include('#challenge').include(LAB.reading).analyze();
      expect(results.violations).toEqual([]);
      const tooWide = await page.locator(`#challenge, ${LAB.reading}`).evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(tooWide).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(0);
    });
  }
});
