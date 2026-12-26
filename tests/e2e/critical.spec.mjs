import { test, expect } from './fixtures.mjs';

/**
 * E2E: regressioni dei problemi gravi emersi dalla review di dicembre 2026.
 *  - un link di invito non risponde (né tocca la rete) senza conferma;
 *  - "Solo relay TURN" senza TURN si ferma invece di esporre l'IP;
 *  - gli squilli arrivano anche dopo ore di app aperta;
 *  - i messaggi in coda durante l'upgrade post-quantum non rompono la chat.
 */

const RELAY_URL = 'https://localhost:8443/relay';
const TURN_REPLY = { iceServers: [{ urls: ['turn:127.0.0.1:9?transport=udp'], username: 'u', credential: 'c' }] };

async function device(browser, alias, { baseURL, clockAt = null, turn = null } = {}) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, serviceWorkers: 'block', ...(baseURL ? { baseURL } : {}) });
  const net = [];
  await context.route((u) => u.hostname !== 'localhost', (r) => {
    net.push(r.request().url());
    if (turn && r.request().url().endsWith('/turn/ice')) {
      return r.fulfill({ json: turn, headers: { 'access-control-allow-origin': '*' } });
    }
    return r.abort();
  });
  await context.addInitScript(() => {
    const Real = window.RTCPeerConnection;
    window.__pcs = [];
    window.RTCPeerConnection = class extends Real { constructor(c) { super(c); window.__pcs.push(c); } };
  });
  const page = await context.newPage();
  page.on('request', (r) => { if (r.url().includes('/relay/')) net.push(r.url()); });
  if (clockAt) await page.clock.install({ time: clockAt });
  await page.goto('/');
  await page.fill('#input-alias', alias);
  await page.click('#form-onboarding button[type="submit"]');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  await page.click('#btn-settings');
  await page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
  const fingerprint = (await page.textContent('#settings-fingerprint')).trim();
  const ecdhPub = (await page.textContent('#settings-ecdh')).trim();
  await page.fill('#input-relay-url', RELAY_URL);
  await page.locator('#input-relay-url').dispatchEvent('change');
  await expect(page.locator('#relay-state')).toContainText('✓', { timeout: 15000 });
  await page.click('#screen-settings .btn-back');
  return { context, page, net, alias, fingerprint, ecdhPub };
}

async function saveContact(dev, peer) {
  await dev.page.evaluate((c) => localStorage.setItem('urielchat-contacts-v1', JSON.stringify([c])),
    { alias: peer.alias, fingerprint: peer.fingerprint, pk: null, ecdhPub: peer.ecdhPub, savedAt: Date.now() });
}

async function hostInvite(dev) {
  await dev.page.click('#btn-host');
  await expect(dev.page.locator('#host-code-text')).toHaveValue(/^UC3I\./, { timeout: 20000 });
  return dev.page.inputValue('#host-code-text');
}

async function say(from, to, text) {
  await from.page.fill('#input-message', text);
  await from.page.click('#form-compose button[type="submit"]');
  await expect(to.page.locator('#chat-log')).toContainText(text, { timeout: 15000 });
}

test('link di invito: nessuna risposta né rete senza conferma; poi la chat si apre', async ({ browser }) => {
  const host = await device(browser, 'Ospite');
  const guest = await device(browser, 'Invitata');
  const invite = await hostInvite(host);

  guest.net.length = 0;
  const open = () => guest.page.evaluate((c) => { location.hash = '#join=' + encodeURIComponent(c); }, invite);
  await open();
  await expect(guest.page.locator('#uc-modal')).toBeVisible();
  await expect(guest.page.locator('#uc-modal-msg')).toContainText('Ospite');
  await guest.page.waitForTimeout(1500);
  expect(guest.net).toEqual([]);
  expect(await guest.page.evaluate(() => window.__pcs.length)).toBe(0);

  await guest.page.click('#uc-modal-cancel');
  await expect(guest.page.locator('#screen-home')).toHaveClass(/active/);
  expect(await guest.page.evaluate(() => window.__pcs.length)).toBe(0);

  // stesso link all'avvio dell'app (percorso reale): conferma, poi tutto automatico
  await guest.page.goto('about:blank');
  await guest.page.goto('/#join=' + encodeURIComponent(invite));
  await expect(guest.page.locator('#uc-modal')).toBeVisible();
  await guest.page.click('#uc-modal-ok');
  for (const d of [host, guest]) await expect(d.page.locator('#screen-chat')).toHaveClass(/active/, { timeout: 30000 });
  await say(guest, host, 'ciao-dal-link');
  await say(host, guest, 'benvenuta');
  await host.context.close();
  await guest.context.close();
});

test('link di invito non valido: errore visibile, nessuna connessione', async ({ browser }) => {
  const d = await device(browser, 'Prudente');
  await d.page.evaluate(() => { location.hash = '#join=UC3I.' + 'A'.repeat(400); });
  await expect(d.page.locator('#toast')).toBeVisible();
  await expect(d.page.locator('#uc-modal')).toBeHidden();
  expect(await d.page.evaluate(() => window.__pcs.length)).toBe(0);
  await d.context.close();
});

test('"Solo relay TURN": senza TURN si ferma, con TURN usa solo il relay', async ({ browser }) => {
  for (const turn of [null, TURN_REPLY]) {
    const d = await device(browser, 'Riservata', { turn });
    await d.page.evaluate(() => localStorage.setItem('urielchat-relay-only-v1', '1'));
    await d.page.reload();
    await expect(d.page.locator('#screen-home')).toHaveClass(/active/);
    await d.page.click('#btn-host');
    if (turn) {
      await expect(d.page.locator('#host-code-text')).toHaveValue(/^UC3I\./, { timeout: 20000 });
      expect(await d.page.evaluate(() => window.__pcs.map((c) => c.iceTransportPolicy))).toEqual(['relay']);
    } else {
      await expect(d.page.locator('#host-status')).toContainText('Relay TURN non disponibile', { timeout: 15000 });
      expect(await d.page.evaluate(() => window.__pcs.length)).toBe(0);
    }
    await d.context.close();
  }
});

test('app aperta da 5 ore: lo squillo di un contatto arriva ancora', async ({ browser }) => {
  const now = Date.now();
  const bob = await device(browser, 'Bob', { clockAt: now });
  const alice = await device(browser, 'Alice', { clockAt: now + 5 * 3600000 });
  await saveContact(bob, alice);
  await saveContact(alice, bob);
  await bob.page.reload();
  await expect(bob.page.locator('#screen-home')).toHaveClass(/active/);
  await expect.poll(() => bob.net.filter((u) => u.includes('/poll')).length, { timeout: 15000 }).toBeGreaterThan(2);
  // cambia solo l'ora: i timer continuano, quindi il canale resta sano (un salto con
  // fastForward lo farebbe sembrare morto e il riavvio nasconderebbe il problema)
  await bob.page.clock.setSystemTime(now + 5 * 3600000);
  await bob.page.waitForTimeout(3000);
  await bob.page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await bob.page.waitForTimeout(1500);

  await alice.page.click('#btn-contacts');
  await alice.page.click('.contact-connect');
  await alice.page.click('#btn-chat-connect');
  await expect(bob.page.locator('#call-banner')).toBeVisible({ timeout: 25000 });
  await expect(bob.page.locator('#call-banner-text')).toContainText('Alice');
  await bob.context.close();
  await alice.context.close();
});

test('messaggi in coda da entrambi durante l\'upgrade post-quantum: la chat resta viva', async ({ browser }) => {
  const a = await device(browser, 'Alice', { baseURL: process.env.UC_BASE_A });
  const b = await device(browser, 'Bob', { baseURL: process.env.UC_BASE_B });
  await saveContact(a, b);
  await saveContact(b, a);
  for (const [d, n] of [[a, 'A'], [b, 'B']]) {
    await d.page.click('#btn-contacts');
    await d.page.click('.contact-connect');
    await d.page.click('#btn-chat-connect');
    await expect(d.page.locator('#screen-chat')).toHaveClass(/active/);
    for (let i = 0; i < 3; i++) {
      await d.page.fill('#input-message', 'coda-' + n + i);
      await d.page.press('#input-message', 'Enter');
    }
  }
  for (const [d, n] of [[a, 'B'], [b, 'A']]) {
    for (let i = 0; i < 3; i++) await expect(d.page.locator('#chat-log')).toContainText('coda-' + n + i, { timeout: 40000 });
  }
  for (let i = 0; i < 4; i++) { await say(a, b, 'da-A-' + i); await say(b, a, 'da-B-' + i); }
  for (const d of [a, b]) {
    await expect(d.page.locator('#screen-chat')).toContainText('· PQ');
    await expect(d.page.locator('#chat-log')).not.toContainText('illeggibile');
  }
  await a.context.close();
  await b.context.close();
});
