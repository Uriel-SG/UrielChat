import { test, expect } from '@playwright/test';
import { startPagesLike } from './pages-like.mjs';

/**
 * E2E: primo avvio con PIN e avvio offline dell'app installata.
 * Usa un server proprio che imita Cloudflare Pages (308 su /index.html, gzip) e
 * che si può spegnere davvero per simulare l'assenza di rete.
 */

async function newDevice(browser, base, { biometrics = true } = {}) {
  const context = await browser.newContext({ baseURL: base });
  await context.route((u) => u.hostname !== 'localhost', (r) => r.abort());
  // il wizard è saltato quando navigator.webdriver è true: qui serve quello vero
  await context.addInitScript((bio) => {
    Object.defineProperty(Navigator.prototype, 'webdriver', { get: () => false });
    if (!bio) delete window.PublicKeyCredential;
  }, biometrics);
  const page = await context.newPage();
  await page.goto('/');
  await page.fill('#input-alias', 'Mario');
  await page.click('#form-onboarding button[type="submit"]');
  await expect(page.locator('#screen-welcome')).toHaveClass(/active/);
  return { context, page };
}

for (const biometrics of [true, false]) {
  test('primo avvio: impostare il PIN porta alla Home (biometria ' + (biometrics ? 'disponibile' : 'assente') + ')', async ({ browser }) => {
    const srv = await startPagesLike();
    const { context, page } = await newDevice(browser, srv.base, { biometrics });
    await page.click('#btn-wiz-tour-next');
    await page.fill('#input-wiz-pin', '4821');
    await page.fill('#input-wiz-pin2', '4821');
    await page.click('#btn-wiz-pin-save');
    await expect(page.locator('#wiz-step-pin')).toBeHidden();
    await expect(page.locator('#wiz-pin-err')).toHaveText('');
    if (biometrics) {
      await expect(page.locator('#wiz-step-bio')).toBeVisible();
      await page.click('#btn-wiz-bio-skip');
    }
    await expect(page.locator('#wiz-step-notif:visible, #screen-home.active')).toHaveCount(1);
    if (await page.locator('#wiz-step-notif').isVisible()) await page.click('#btn-wiz-notif-skip');
    await expect(page.locator('#screen-home')).toHaveClass(/active/);

    // il PIN è attivo davvero: al riavvio l'app è bloccata e si sblocca
    await page.reload();
    await expect(page.locator('#screen-lock')).toHaveClass(/active/);
    await page.fill('#input-unlock-pin', '4821');
    await page.click('#form-unlock button[type="submit"]');
    await expect(page.locator('#screen-home')).toHaveClass(/active/);
    await context.close();
    await srv.stop();
  });
}

test('app installata: si apre senza rete, anche dal vecchio indirizzo /index.html', async ({ browser }) => {
  const srv = await startPagesLike();
  const { context, page } = await newDevice(browser, srv.base);
  await page.click('#btn-wiz-skip-all');
  await page.evaluate(() => navigator.serviceWorker.ready);
  await expect.poll(() => page.evaluate(() => Boolean(navigator.serviceWorker.controller))).toBe(true);
  await page.goto('/index.html');   // online: il redirect continua a funzionare
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  await page.close();

  await srv.stop();
  for (const url of ['/', '/index.html', '/index.html?utm=x', '/invite']) {
    const offline = await context.newPage();
    await offline.goto(url);
    await expect(offline.locator('#screen-home'), url).toHaveClass(/active/, { timeout: 15000 });
    await expect(offline.locator('#home-alias')).toHaveText('Mario');
    await offline.close();
  }
  await context.close();
});
