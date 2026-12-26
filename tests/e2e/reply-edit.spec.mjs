import { test, expect } from './fixtures.mjs';

/** E2E: risposta a un messaggio, modifica, menu del messaggio e scorrimento. */

const RELAY_URL = 'https://localhost:8443/relay';

let devices = 0;
async function device(browser, alias, opts = {}) {
  const extraHTTPHeaders = { 'x-forwarded-for': `10.0.${process.pid % 250}.${++devices}` };   // limite del relay per dispositivo
  const context = await browser.newContext({ ignoreHTTPSErrors: true, extraHTTPHeaders, ...opts });
  await context.route((u) => u.hostname !== 'localhost', (r) => r.abort());
  await context.addInitScript((relay) => localStorage.setItem('urielchat-relay-v1', relay), RELAY_URL);
  const page = await context.newPage();
  const rooms = new Set();
  page.on('request', (r) => { const m = /\/relay\/room\/([a-f0-9]{32})/.exec(r.url()); if (m) rooms.add(m[1]); });
  await page.goto('/');
  await page.fill('#input-alias', alias);
  await page.click('#form-onboarding button[type="submit"]');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  const id = await page.evaluate(async () => {
    const { loadIdentity } = await import('/js/crypto/identity.js');
    const { toHex } = await import('/js/crypto/util.js');
    const me = await loadIdentity();
    return { alias: me.alias, fingerprint: me.fingerprint, ecdhPub: toHex(me.ecdhPubRaw) };
  });
  return { context, page, id, rooms };
}
const save = async (d, o) => {
  await d.page.evaluate((c) => {
    localStorage.setItem('urielchat-contacts-v1', JSON.stringify([c]));
    localStorage.setItem('urielchat-home-view-v1', 'chat');
  }, { ...o.id, pk: null, savedAt: Date.now() });
  await d.page.reload();
  await expect(d.page.locator('.chat-row')).toHaveCount(1);
};
const pair = async (browser, optsA) => {
  const [a, b] = await Promise.all([device(browser, 'Alice', optsA), device(browser, 'Bob')]);
  await Promise.all([save(a, b), save(b, a)]);
  return [a, b];
};
const connect = async (from, to) => {
  if (!(await from.page.locator('#screen-chat').evaluate((e) => e.classList.contains('active')))) await from.page.click('.chat-row-open');
  const btn = from.page.locator('#btn-chat-connect');   // nascosto se scrivere ha già avviato la chiamata
  if (await btn.isVisible()) await btn.click();
  await expect(to.page.locator('#call-banner')).toBeVisible({ timeout: 30000 });
  await to.page.click('#btn-ring-answer');
  await expect(to.page.locator('#screen-chat')).toHaveClass(/active/, { timeout: 30000 });
  await expect(from.page.locator('#btn-chat-connect')).toBeHidden({ timeout: 30000 });
};
/** Limite noto: riaperta l'app, richiamando entro circa 2 minuti si può ripescare dal relay il codice di prima. */
const forgetCalls = (d) => Promise.all([...d.rooms].map((r) => d.context.request.post(`${RELAY_URL}/room/${r}/clear`)));
const send = async (d, text) => { await d.page.fill('#input-message', text); await d.page.press('#input-message', 'Enter'); };
const msg = (d, dir, text) => d.page.locator(`.msg.${dir}`).filter({ has: d.page.locator('.msg-text', { hasText: text }) });
const menu = async (d, dir, text, action) => { await msg(d, dir, text).click({ button: 'right' }); await d.page.click('#msg-sheet-' + action); };
const stored = (d, o) => d.page.evaluate(async (fp) => JSON.stringify(await (await import('/js/store/history.js')).loadContactHistory(fp)), o.id.fingerprint);
const done = (...ds) => Promise.all(ds.map((d) => d.context.close()));

test('risposta e modifica tra due contatti collegati, conservate dopo il riavvio', async ({ browser }) => {
  test.setTimeout(90000);
  const [a, b] = await pair(browser);
  await connect(a, b);
  await send(a, 'ci vediamo alle 8');
  await expect(msg(b, 'in', 'ci vediamo alle 8')).toHaveCount(1);

  // Bob risponde citando
  await menu(b, 'in', 'ci vediamo alle 8', 'reply');
  await expect(b.page.locator('#compose-ref-title')).toHaveText('Rispondi a Alice');
  await expect(b.page.locator('#compose-ref-text')).toHaveText('ci vediamo alle 8');
  await send(b, 'va bene');
  await expect(b.page.locator('#compose-ref')).toBeHidden();
  const quoteA = msg(a, 'in', 'va bene').locator('.msg-quote');
  await expect(quoteA.locator('.msg-quote-who')).toHaveText('Tu');
  await expect(quoteA.locator('.msg-quote-text')).toHaveText('ci vediamo alle 8');
  await expect(msg(b, 'out', 'va bene').locator('.msg-quote-who')).toHaveText('Alice');
  await quoteA.click();
  await expect(msg(a, 'out', 'ci vediamo alle 8')).toHaveClass(/msg-flash/);

  // la risposta successiva è normale; la bozza sopravvive a una modifica
  await a.page.fill('#input-message', 'bozza');
  await menu(a, 'out', 'ci vediamo alle 8', 'edit');
  await expect(a.page.locator('#input-message')).toHaveValue('ci vediamo alle 8');
  await send(a, 'ci vediamo alle 9');
  await expect(a.page.locator('#input-message')).toHaveValue('bozza');
  await a.page.fill('#input-message', '');
  await expect(msg(b, 'in', 'ci vediamo alle 9').locator('.meta')).toContainText('modificato');
  await expect(b.page.locator('.msg.in')).toHaveCount(1);
  await expect(msg(b, 'out', 'va bene').locator('.msg-quote-text')).toHaveText('ci vediamo alle 9');
  await expect(quoteA.locator('.msg-quote-text')).toHaveText('ci vediamo alle 9');
  await expect(msg(a, 'out', 'ci vediamo alle 9').locator('.msg-status')).toHaveAttribute('data-status', 'delivered');

  // i messaggi dell'altro non si modificano
  await msg(a, 'in', 'va bene').click({ button: 'right' });
  await expect(a.page.locator('#msg-sheet-edit')).toBeHidden();
  await expect(a.page.locator('#msg-sheet-reply')).toBeVisible();
  await a.page.click('#msg-sheet-cancel');

  // dopo il riavvio resta tutto, e del vecchio testo non c'è traccia
  for (const [d, o] of [[a, b], [b, a]]) {
    await expect.poll(() => stored(d, o)).toContain('va bene');
    expect(await stored(d, o)).not.toContain('alle 8');
  }
  await b.page.reload();
  await b.page.click('.chat-row-open');
  await expect(msg(b, 'in', 'ci vediamo alle 9').locator('.msg-edited')).toHaveCount(1);
  await expect(msg(b, 'out', 'va bene').locator('.msg-quote-text')).toHaveText('ci vediamo alle 9');

  // eliminato: sparisce anche dalle citazioni, a video e su disco
  await menu(b, 'in', 'ci vediamo alle 9', 'delete');
  await b.page.click('#uc-modal-ok');
  await expect(msg(b, 'out', 'va bene').locator('.msg-quote-text')).toHaveText('Messaggio eliminato');
  await expect.poll(() => stored(b, a)).not.toContain('alle 9');
  await done(a, b);
});

test('contatto offline: la correzione prima dell\'invio non si vede, quella dopo resta in attesa', async ({ browser }) => {
  test.setTimeout(90000);
  const [a, b] = await pair(browser);
  await a.page.click('.chat-row-open');
  await send(a, 'primo erato');
  await menu(a, 'out', 'primo erato', 'edit');
  await send(a, 'primo errato');
  await expect(msg(a, 'out', 'primo errato').locator('.msg-edited')).toHaveCount(0);
  await menu(a, 'out', 'primo errato', 'reply');
  await send(a, 'secondo');
  await connect(a, b);
  await expect(b.page.locator('.msg.in')).toHaveCount(2, { timeout: 20000 });
  await expect(msg(b, 'in', 'primo errato').locator('.msg-edited')).toHaveCount(0);
  await expect(msg(b, 'in', 'secondo').locator('.msg-quote-who')).toHaveText('Alice');
  await expect(a.page.locator('.msg-status[data-status="delivered"]')).toHaveCount(2);

  // Bob chiude; Alice corregge, riavvia l'app, poi si ricollegano
  await b.page.goto('about:blank');
  await a.page.reload();
  await a.page.click('.chat-row-open');
  await menu(a, 'out', 'primo errato', 'edit');
  await send(a, 'primo corretto');
  await expect(msg(a, 'out', 'primo corretto').locator('.msg-status')).toHaveAttribute('data-status', 'queued');
  await a.page.waitForTimeout(400);
  await a.page.reload();
  await a.page.click('.chat-row-open');
  await expect(a.page.locator('.msg.out')).toHaveCount(2);
  await expect(msg(a, 'out', 'primo corretto').locator('.msg-status')).toHaveAttribute('data-status', 'queued');
  await forgetCalls(a);
  await b.page.goto('/');
  await connect(a, b);
  await expect(msg(b, 'in', 'primo corretto').locator('.msg-edited')).toHaveCount(1, { timeout: 20000 });
  await expect(b.page.locator('.msg.in')).toHaveCount(2);
  await expect(msg(b, 'in', 'secondo').locator('.msg-quote-text')).toHaveText('primo corretto');
  await expect(msg(a, 'out', 'primo corretto').locator('.msg-status')).toHaveAttribute('data-status', 'delivered');
  await expect(a.page.locator('.msg.system', { hasText: 'versione precedente' })).toHaveCount(0);
  await expect.poll(() => a.page.evaluate(async (fp) => (await (await import('/js/store/history.js')).loadOutbox(fp)).length, b.id.fingerprint)).toBe(0);
  await done(a, b);
});

test('allegato in risposta, messaggio a tempo citato senza contenuto, menu e Annulla', async ({ browser }) => {
  test.setTimeout(90000);
  const [a, b] = await pair(browser);
  await connect(a, b);
  await a.page.setInputFiles('#input-file', { name: 'nota.txt', mimeType: 'text/plain', buffer: Buffer.from('x') });
  await a.page.click('#btn-send');
  const file = b.page.locator('.msg.in', { hasText: 'nota.txt' });
  await file.click({ button: 'right' });
  await expect(b.page.locator('#msg-sheet-copy')).toBeHidden();
  await expect(b.page.locator('#msg-sheet-edit')).toBeHidden();
  await b.page.click('#msg-sheet-reply');
  await b.page.setInputFiles('#input-file', { name: 'replica.txt', mimeType: 'text/plain', buffer: Buffer.from('y') });
  await b.page.click('#btn-send');
  await expect(a.page.locator('.msg.in', { hasText: 'replica.txt' }).locator('.msg-quote-text')).toHaveText('📎 nota.txt');

  // Esc annulla la risposta; Indietro chiude il menu e non la chat
  await file.click({ button: 'right' });
  await b.page.click('#msg-sheet-reply');
  await b.page.press('#input-message', 'Escape');
  await expect(b.page.locator('#compose-ref')).toBeHidden();
  await file.click({ button: 'right' });
  await b.page.goBack();
  await expect(b.page.locator('#msg-sheet')).toBeHidden();
  await expect(b.page.locator('#screen-chat')).toHaveClass(/active/);

  await a.page.click('#btn-chat-menu');
  await a.page.click('#menu-ttl');
  await send(a, 'password-effimera');
  await a.page.click('#btn-chat-menu');
  for (let i = 0; i < 6 && !(await a.page.locator('#menu-ttl').textContent()).includes('Off'); i++) {
    await a.page.click('#menu-ttl');
    if (await a.page.locator('#menu-sheet').isHidden()) await a.page.click('#btn-chat-menu');
  }
  await a.page.click('#menu-cancel').catch(() => {});
  await menu(b, 'in', 'password-effimera', 'reply');
  await expect(b.page.locator('#compose-ref-text')).not.toContainText('password');
  await send(b, 'ricevuta');
  await expect(msg(a, 'in', 'ricevuta').locator('.msg-quote-text')).toContainText('Messaggio a tempo');
  expect((await stored(a, b)) + (await stored(b, a))).not.toContain('password-effimera');
  await done(a, b);
});

test('chi ha la versione precedente: la risposta arriva, la modifica viene segnalata', async ({ browser }) => {
  test.setTimeout(90000);
  const [a, b] = await pair(browser);
  // v77: conferma la modifica senza `ed`, come un doppione, e non manda citazioni
  await b.context.route('**/js/main.js', async (r) => {
    const body = await (await r.fetch()).text();
    const old = body.replace("if (msg.ed === 1 && hasValidId) {", 'if (false) {').replace('const re = refFromWire(msg.re);', 'const re = null;');
    if (old === body) throw new Error('simulazione non applicata');
    await r.fulfill({ contentType: 'text/javascript', body: old });
  });
  await b.page.evaluate(async () => { for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister(); });
  await b.page.reload();
  await connect(a, b);
  await send(a, 'originale');
  await expect(msg(a, 'out', 'originale').locator('.msg-status')).toHaveAttribute('data-status', 'delivered');
  await menu(a, 'out', 'originale', 'reply');
  await send(a, 'risposta');
  await expect(msg(b, 'in', 'risposta')).toHaveCount(1);
  await menu(a, 'out', 'originale', 'edit');
  await send(a, 'cambiato');
  await expect(a.page.locator('.msg.system', { hasText: 'versione precedente' })).toHaveCount(1);
  await expect(b.page.locator('.msg.in')).toHaveCount(2);
  await expect(msg(b, 'in', 'originale')).toHaveCount(1);
  await done(a, b);
});

test('telefono: scorrere a destra risponde, scorrere in verticale no, tenere premuto apre il menu', async ({ browser }) => {
  const [a, b] = await pair(browser, { viewport: { width: 390, height: 780 }, hasTouch: true, isMobile: true });
  await a.page.click('.chat-row-open');
  for (let i = 0; i < 14; i++) {
    await a.page.fill('#input-message', 'messaggio numero ' + i);
    await a.page.click('#btn-send');   // sul telefono Invio va a capo
  }
  await expect(a.page.locator('.msg.out')).toHaveCount(14);
  const cdp = await a.context.newCDPSession(a.page);
  const drag = async (dx, dy, hold = 0) => {
    const box = await a.page.locator('.msg.out').last().boundingBox();
    const x = box.x + 30; const y = box.y + box.height / 2;
    await cdp.send('Input.dispatchTouchEvent', { type: 'touchStart', touchPoints: [{ x, y }] });
    if (hold) await a.page.waitForTimeout(hold);
    for (let i = 1; i <= 8 && (dx || dy); i++) {
      await cdp.send('Input.dispatchTouchEvent', { type: 'touchMove', touchPoints: [{ x: x + dx * i / 8, y: y + dy * i / 8 }] });
      await a.page.waitForTimeout(16);
    }
    await cdp.send('Input.dispatchTouchEvent', { type: 'touchEnd', touchPoints: [] });
  };
  const ref = a.page.locator('#compose-ref');
  await drag(30, 0);
  await expect(ref).toBeHidden();
  const top = await a.page.locator('#chat-log').evaluate((e) => e.scrollTop);
  await drag(6, 160);
  await expect(ref).toBeHidden();
  await expect.poll(() => a.page.locator('#chat-log').evaluate((e) => e.scrollTop)).toBeLessThan(top);
  await a.page.locator('#chat-log').evaluate((e) => { e.scrollTop = e.scrollHeight; });
  await a.page.waitForTimeout(300);
  await drag(100, 4);
  await expect(ref).toBeVisible();
  if (process.env.SHOT) await a.page.screenshot({ path: process.env.SHOT + '/reply.png' });
  await expect(a.page.locator('#compose-ref-text')).toHaveText('messaggio numero 13');
  await expect.poll(() => a.page.locator('.msg.out').last().evaluate((e) => e.style.transform)).toBe('');
  await a.page.click('#btn-compose-ref-clear');
  await a.page.waitForTimeout(300);
  // alzare il dito non deve premere la voce comparsa sotto
  for (const hold of [540, 560, 600, 700]) {
    await drag(0, 0, hold);
    await a.page.waitForTimeout(250);
    await expect(a.page.locator('#msg-sheet')).toBeVisible();
    await expect(ref).toBeHidden();
    if (hold !== 700) await a.page.click('#msg-sheet-cancel');
  }
  if (process.env.SHOT) await a.page.screenshot({ path: process.env.SHOT + '/sheet.png' });
  await done(a, b);
});
