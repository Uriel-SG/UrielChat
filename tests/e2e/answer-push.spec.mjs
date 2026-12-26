import { test, expect } from './fixtures.mjs';
import { startPagesLike } from './pages-like.mjs';

/**
 * E2E: chi risponde a una mia chiamata manda anche lui la "sveglia". Se sono già
 * nella chat non deve comparire "Qualcuno ti sta chiamando"; le chiamate vere sì.
 * Service worker vero: il push lo consegna il browser (CDP), quando l'app del
 * contatto chiama davvero il server di sveglia (finto).
 */

const RELAY_URL = 'https://localhost:8443/relay';
const WAKE = 'https://wake.test';

async function device(browser, base, alias) {
  const context = await browser.newContext({ baseURL: base, ignoreHTTPSErrors: true });
  const wakes = [];
  const d = { context, wakes, onWake: async () => {} };
  await context.route((u) => u.hostname !== 'localhost', async (r) => {
    if (!r.request().url().startsWith(WAKE + '/wake/ring')) { await r.abort(); return; }
    if (r.request().method() === 'POST') { wakes.push(Date.now()); await d.onWake(); }
    await r.fulfill({ status: 200, contentType: 'application/json', body: '{"ok":true}',
      headers: { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*' } });
  });
  await context.addInitScript((relay) => localStorage.setItem('urielchat-relay-v1', relay), RELAY_URL);
  const page = await context.newPage();
  d.page = page;
  await page.goto('/');
  await page.fill('#input-alias', alias);
  await page.click('#form-onboarding button[type="submit"]');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  await expect.poll(() => page.evaluate(() => Boolean(navigator.serviceWorker.controller))).toBe(true);
  d.id = await page.evaluate(async () => {
    const { loadIdentity } = await import('/js/crypto/identity.js');
    const { toHex } = await import('/js/crypto/util.js');
    const me = await loadIdentity();
    return { alias: me.alias, fingerprint: me.fingerprint, ecdhPub: toHex(me.ecdhPubRaw) };
  });
  const cdp = await context.newCDPSession(page);
  let reg = null;
  cdp.on('ServiceWorker.workerRegistrationUpdated', ({ registrations }) => { reg = registrations.find((r) => !r.isDeleted) || reg; });
  await cdp.send('ServiceWorker.enable');
  await expect.poll(() => reg?.registrationId).toBeTruthy();
  d.push = () => cdp.send('ServiceWorker.deliverPushMessage', { origin: base, registrationId: reg.registrationId, data: '' });
  // il browser senza finestra nega sempre le notifiche: si registra ciò che il service worker mostrerebbe
  const sw = context.serviceWorkers()[0];
  await sw.evaluate(() => {
    self.__shown = [];
    self.registration.showNotification = async (title, o) => { self.__shown.push(o.body); };
  });
  d.notes = () => sw.evaluate(() => self.__shown);
  d.clearNotes = () => sw.evaluate(() => { self.__shown = []; });
  return d;
}

const saveContacts = async (d, list) => {
  await d.page.evaluate((l) => {
    localStorage.setItem('urielchat-contacts-v1', JSON.stringify(l));
    localStorage.setItem('urielchat-home-view-v1', 'chat');
  }, list);
  await d.page.reload();
  await expect(d.page.locator('.chat-row')).toHaveCount(list.length);
};
const card = (o) => ({ ...o.id, pk: null, savedAt: Date.now(), wake: { url: WAKE, token: 'x'.repeat(43), powBits: 0 } });
const GENERIC = 'Qualcuno ti sta chiamando. Tocca per aprire l\'app.';

test('chi risponde alla mia chiamata non viene annunciato come una chiamata', async ({ browser }) => {
  const srv = await startPagesLike();
  const [a, b] = await Promise.all([device(browser, srv.base, 'Alice'), device(browser, srv.base, 'Bob')]);
  await saveContacts(a, [card(b)]);
  await saveContacts(b, [card(a)]);

  // app aperta ma nessuna chiamata mia: l'avviso esce come sempre
  await a.push();
  await expect.poll(a.notes).toEqual([GENERIC]);
  await a.clearNotes();

  // la sveglia di Bob arriva subito ad Alice, prima ancora del suo squillo
  b.onWake = a.push;
  await a.page.bringToFront();
  await a.page.click('.chat-row-open');
  await a.page.click('#btn-chat-connect');
  await expect(b.page.locator('#call-banner')).toBeVisible({ timeout: 30000 });
  await b.page.click('#btn-ring-answer');
  for (const d of [a, b]) await expect(d.page.locator('#chat-log')).toContainText('Chat cifrata end-to-end', { timeout: 40000 });
  expect(b.wakes).toHaveLength(1);            // chi risponde continua a mandarla
  await a.page.waitForTimeout(1500);
  expect(await a.notes()).toEqual([]);

  // a chat aperta un altro push è di qualcun altro: si annuncia
  await a.push();
  await expect.poll(a.notes).toEqual([GENERIC]);
  await Promise.all([a.context.close(), b.context.close()]);
  await srv.stop();
});

test('mentre chiamo Bob mi chiama Carl: la notifica arriva', async ({ browser }) => {
  const srv = await startPagesLike();
  const [a, b, c] = await Promise.all(['Alice', 'Bob', 'Carl'].map((n) => device(browser, srv.base, n)));
  await saveContacts(a, [card(b), card(c)]);
  await saveContacts(c, [card(a)]);
  await a.page.waitForTimeout(1000);
  c.onWake = a.push;
  await a.page.locator('.chat-row-open', { hasText: 'Bob' }).click();
  await a.page.click('#btn-chat-connect');
  await a.page.waitForTimeout(1000);
  await c.page.click('.chat-row-open');
  await c.page.click('#btn-chat-connect');
  await expect.poll(a.notes, { timeout: 15000 }).toEqual([GENERIC]);
  await Promise.all([a, b, c].map((d) => d.context.close()));
  await srv.stop();
});

test('il contatto risponde mentre ho messo via il telefono: avviso con il testo giusto', async ({ browser }) => {
  const srv = await startPagesLike();
  const [a, b] = await Promise.all([device(browser, srv.base, 'Alice'), device(browser, srv.base, 'Bob')]);
  await saveContacts(a, [card(b)]);
  await saveContacts(b, [card(a)]);
  // per il service worker l'app di Alice è in secondo piano
  await a.context.serviceWorkers()[0].evaluate(() => {
    const real = self.clients.matchAll.bind(self.clients);
    self.clients.matchAll = async (o) => (await real(o)).map((c) => ({
      visibilityState: 'hidden', postMessage: (...args) => c.postMessage(...args),
    }));
  });
  b.onWake = a.push;
  await a.page.click('.chat-row-open');
  await a.page.click('#btn-chat-connect');
  await expect(b.page.locator('#call-banner')).toBeVisible({ timeout: 30000 });
  await b.page.click('#btn-ring-answer');
  await expect.poll(a.notes, { timeout: 20000 })
    .toEqual(['Il contatto che hai chiamato sta rispondendo: tocca per tornare alla chat.']);
  await Promise.all([a.context.close(), b.context.close()]);
  await srv.stop();
});
