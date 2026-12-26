import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { gzipSync } from 'node:zlib';
import { dirname, extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test, expect } from '@playwright/test';

/**
 * E2E: primo avvio con PIN e avvio offline dell'app installata.
 * Usa un server proprio che imita Cloudflare Pages (308 su /index.html, gzip) e
 * che si può spegnere davvero per simulare l'assenza di rete.
 */

const PUB = normalize(join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'public'));
const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml',
  '.webmanifest': 'application/manifest+json', '.png': 'image/png', '.webp': 'image/webp',
};

async function startPagesLike() {
  const srv = createServer(async (req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    if (path === '/index.html') { res.writeHead(308, { location: '/' }); res.end(); return; }
    const file = normalize(join(PUB, path === '/' ? 'index.html' : path));
    try {
      if (!file.startsWith(PUB + sep)) throw new Error('fuori da public');
      const body = gzipSync(await readFile(file));
      res.writeHead(200, { 'content-type': MIME[extname(file)] || 'application/octet-stream', 'content-encoding': 'gzip' });
      res.end(body);
    } catch { res.writeHead(404); res.end(); }
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return {
    base: 'http://localhost:' + srv.address().port,
    stop: () => new Promise((r) => { srv.close(r); srv.closeAllConnections(); }),
  };
}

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
