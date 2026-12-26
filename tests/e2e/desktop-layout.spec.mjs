import { test, expect } from './fixtures.mjs';

/** Su uno schermo da PC pulsanti e campi restano in colonna, su ogni schermata. */
test('schermo largo: nessun pulsante o campo si allarga a tutta la finestra', async ({ browser }) => {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1917, height: 956 } });
  await context.route((u) => u.hostname !== 'localhost', (r) => r.abort());
  const page = await context.newPage();
  await page.goto('/');
  const wide = await page.evaluate(() => {
    const out = [];
    for (const s of document.querySelectorAll('.screen')) {
      document.querySelectorAll('.screen').forEach((x) => x.classList.toggle('active', x === s));
      // anche ciò che compare solo a volte (menu allegati, ricerca, passi della guida)
      for (const h of s.querySelectorAll('[hidden]:not(input[type="file"])')) h.hidden = false;
      for (const e of s.querySelectorAll('button, input:not([type="file"]), select, textarea, summary')) {
        const w = Math.round(e.getBoundingClientRect().width);
        if (w > 740) out.push(s.id + ' ' + (e.id || e.className) + ' ' + w);
      }
    }
    return out;
  });
  expect(wide).toEqual([]);
  await context.close();
});
