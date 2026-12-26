import { test, expect } from './fixtures.mjs';

/**
 * E2E: allegati a un contatto non collegato. Restano in attesa sul dispositivo,
 * cifrati, e partono quando il contatto risponde; se la linea cade a metà
 * restano in attesa e ripartono, senza doppioni.
 */

const RELAY_URL = 'https://localhost:8443/relay';

async function device(browser, alias) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, geolocation: { latitude: 41.9, longitude: 12.5 } });
  await context.grantPermissions(['geolocation'], { origin: 'https://localhost:8443' });
  await context.route((u) => u.hostname !== 'localhost', (r) => r.abort());
  await context.addInitScript((relay) => {
    localStorage.setItem('urielchat-relay-v1', relay);
    // la CSP vieta di rileggere i blob: per confrontare i byte si tengono da parte
    const create = URL.createObjectURL.bind(URL);
    window.__blobs = new Map();
    URL.createObjectURL = (blob) => { const u = create(blob); window.__blobs.set(u, blob); return u; };
    // microfono finto: un tono vero, registrato dal MediaRecorder del browser
    navigator.mediaDevices.getUserMedia = async () => {
      const ctx = new AudioContext();
      const osc = ctx.createOscillator();
      const out = ctx.createMediaStreamDestination();
      osc.connect(out); osc.start();
      return out.stream;
    };
  }, RELAY_URL);
  const page = await context.newPage();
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
  return { context, page, id };
}

const save = async (d, o) => {
  await d.page.evaluate((c) => {
    localStorage.setItem('urielchat-contacts-v1', JSON.stringify([c]));
    localStorage.setItem('urielchat-home-view-v1', 'chat');
  }, { ...o.id, pk: null, savedAt: Date.now() });
  await d.page.reload();
  await expect(d.page.locator('.chat-row')).toHaveCount(1);
};
const pair = async (browser) => {
  const [a, b] = await Promise.all([device(browser, 'Alice'), device(browser, 'Bob')]);
  await Promise.all([save(a, b), save(b, a)]);
  return [a, b];
};
const attach = async (d, name, buffer, mimeType = 'application/octet-stream') => {
  await d.page.setInputFiles('#input-file', { name, mimeType, buffer });
  await expect(d.page.locator('#pending-attach-name')).toHaveText(name);
};
const noise = (n) => { const b = Buffer.alloc(n); for (let i = 0; i < n; i++) b[i] = (i * 31 + (i >> 8) * 7) & 255; return b; };
/** record su disco che riguardano la coda, con il contenuto grezzo dei file */
const disk = (d) => d.page.evaluate(() => new Promise((res, rej) => {
  const r = indexedDB.open('urielchat');
  r.onerror = () => rej(r.error);
  r.onsuccess = () => {
    const s = r.result.transaction('kv').objectStore('kv');
    const keys = s.getAllKeys(); const vals = s.getAll();
    vals.onsuccess = () => res(keys.result.map((k, i) => [k, vals.result[i]]).filter(([k]) => k.startsWith('outbox:'))
      .map(([k, v]) => ({ file: k.split(':').length === 3, raw: typeof v.ct === 'string' ? atob(v.ct) : Array.from(v.ct.subarray(0, 20000), (x) => String.fromCharCode(x)).join('') })));
  };
}));
const downloaded = (d, name) => d.page.locator('.msg.in', { hasText: name }).locator('a.msg-file-link').evaluate(async (a) => {
  const h = await crypto.subtle.digest('SHA-256', await window.__blobs.get(a.href).arrayBuffer());
  return Array.from(new Uint8Array(h), (x) => x.toString(16).padStart(2, '0')).join('');
});
const sha = async (buf) => Buffer.from(await crypto.subtle.digest('SHA-256', buf)).toString('hex');
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64');

test('foto, file, vocale e posizione restano in attesa, anche a app chiusa, e arrivano quando risponde', async ({ browser }) => {
  test.setTimeout(90000);
  const [a, b] = await pair(browser);
  await b.page.goto('about:blank');           // Bob ha l'app chiusa
  await a.page.click('.chat-row-open');
  await expect(a.page.locator('#btn-attach')).toBeEnabled();

  await attach(a, 'foto.png', PNG, 'image/png');
  await a.page.fill('#input-message', 'guarda la foto');
  await a.page.press('#input-message', 'Enter');
  await expect(a.page.locator('#pending-attach')).toBeHidden();
  await expect(a.page.locator('.msg.out')).toHaveCount(2);

  const big = noise(3 * 1024 * 1024);
  Buffer.from('CONTENUTO-SEGRETO').copy(big, 0);
  await attach(a, 'relazione.bin', big);
  await a.page.click('#btn-send');
  await attach(a, 'sbagliato.txt', Buffer.from('da non inviare'));
  await a.page.click('#btn-send');

  await a.page.click('#btn-attach');
  await a.page.click('#attach-opt-voice');
  await expect(a.page.locator('#voice-rec-bar')).toBeVisible();
  await a.page.waitForTimeout(900);
  await a.page.click('#btn-voice-stop');
  await expect(a.page.locator('#pending-attach-name')).toContainText('vocale-');
  await a.page.click('#btn-send');

  await a.page.click('#btn-attach');
  await a.page.click('#attach-opt-loc');
  await expect(a.page.locator('.msg.out')).toHaveCount(6);
  await expect(a.page.locator('.msg.out .msg-status[data-status="queued"]')).toHaveCount(6);

  // su disco c'è tutto, ma illeggibile; ciò che si elimina sparisce anche da lì
  await expect.poll(async () => (await disk(a)).filter((r) => r.file).length).toBe(4);
  await a.page.locator('.msg.out', { hasText: 'sbagliato.txt' }).click({ button: 'right' });
  await a.page.click('#msg-sheet-delete');
  await a.page.click('#uc-modal-ok');
  await expect.poll(async () => (await disk(a)).filter((r) => r.file).length).toBe(3);
  const raw = (await disk(a)).map((r) => r.raw).join('');
  for (const secret of ['CONTENUTO-SEGRETO', 'relazione.bin', 'guarda la foto']) expect(raw).not.toContain(secret);

  await a.page.reload();                      // app chiusa e riaperta
  await expect(a.page.locator('.chat-row-sub')).toContainText('⏳ 5');
  await a.page.click('.chat-row-open');
  await expect(a.page.locator('.msg.out')).toHaveCount(5);
  await expect(a.page.locator('.msg.out').nth(0).locator('img')).toBeVisible();
  await expect(a.page.locator('.msg.out').nth(1)).toContainText('guarda la foto');
  await a.page.click('#btn-chat-connect');

  await b.page.goto('/');
  await expect(b.page.locator('#call-banner')).toBeVisible({ timeout: 30000 });
  await b.page.click('#btn-ring-answer');
  await expect(b.page.locator('.msg.in')).toHaveCount(5, { timeout: 40000 });
  await expect(b.page.locator('.msg.in').nth(0).locator('img')).toBeVisible();
  await expect(b.page.locator('.msg.in').nth(1)).toContainText('guarda la foto');
  expect(await downloaded(b, 'relazione.bin')).toBe(await sha(big));
  await expect(b.page.locator('.msg.in audio')).toHaveCount(1);
  await expect(b.page.locator('.msg.in .msg-loc-coords')).toContainText('41.90000, 12.50000');
  await expect(b.page.locator('#chat-log')).not.toContainText('sbagliato.txt');

  await expect(a.page.locator('.msg-status[data-status="queued"]')).toHaveCount(0);
  await expect.poll(async () => (await disk(a)).length).toBe(0);
  // consegnati: nella cronologia una volta sola (il file da 3 MB supera il limite della cronologia)
  await a.page.click('#btn-chat-back');
  await a.page.click('.chat-row-open');
  await expect(a.page.locator('.msg.out')).toHaveCount(4);
  await expect(a.page.locator('.msg-status[data-status="queued"]')).toHaveCount(0);
  await a.context.close();
  await b.context.close();
});

test('la linea cade a metà del file: resta in attesa e riparte, una volta sola', async ({ browser }) => {
  test.setTimeout(90000);
  const [a, b] = await pair(browser);
  await a.page.evaluate(() => {
    // dopo 30 frame il canale di Alice si intasa e non si svuota più
    const { send } = RTCDataChannel.prototype;
    let n = 0;
    RTCDataChannel.prototype.send = function (d) { n++; return send.call(this, d); };
    window.__stall = true;
    const real = Object.getOwnPropertyDescriptor(RTCDataChannel.prototype, 'bufferedAmount').get;
    Object.defineProperty(RTCDataChannel.prototype, 'bufferedAmount', { get() { return window.__stall && n > 30 ? 9e9 : real.call(this); } });
    window.__sent = () => n;
  });
  const big = noise(2 * 1024 * 1024);
  await a.page.click('.chat-row-open');
  await attach(a, 'grande.bin', big);
  await a.page.click('#btn-send');
  await expect(b.page.locator('#call-banner')).toBeVisible({ timeout: 30000 });
  await b.page.click('#btn-ring-answer');
  await expect.poll(() => a.page.evaluate(() => window.__sent()), { timeout: 30000 }).toBeGreaterThan(30);
  await b.page.click('#btn-chat-back');
  await expect(a.page.locator('#chat-peer-status')).toContainText('non collegato', { timeout: 20000 });
  await expect(a.page.locator('.msg.out .msg-status')).toHaveAttribute('data-status', 'queued');
  await expect(a.page.locator('#chat-offer-text')).toContainText('1 messaggio in attesa');

  await a.page.evaluate(() => { window.__stall = false; });
  await a.page.click('#btn-chat-connect');
  await expect(b.page.locator('#call-banner')).toBeVisible({ timeout: 40000 });
  await b.page.click('#btn-ring-answer');
  await expect(b.page.locator('.msg.in')).toHaveCount(1, { timeout: 40000 });
  expect(await downloaded(b, 'grande.bin')).toBe(await sha(big));
  await expect(a.page.locator('.msg.out .msg-status')).toHaveAttribute('data-status', 'delivered');
  await a.context.close();
  await b.context.close();
});

test('allegato scelto ma non inviato: resta pronto quando il contatto si collega e quando se ne va', async ({ browser }) => {
  test.setTimeout(60000);
  const [a, b] = await pair(browser);
  await a.page.click('.chat-row-open');
  await a.page.click('#btn-chat-connect');
  await attach(a, 'nota.txt', Buffer.from('ciao'), 'text/plain');
  await expect(b.page.locator('#call-banner')).toBeVisible({ timeout: 30000 });
  await b.page.click('#btn-ring-answer');
  await expect(a.page.locator('#chat-log')).toContainText('Chat cifrata end-to-end', { timeout: 40000 });
  await expect(a.page.locator('#pending-attach-name')).toHaveText('nota.txt');
  await a.page.click('#btn-send');
  await expect(b.page.locator('.msg.in')).toContainText('nota.txt');

  await attach(a, 'seconda.txt', Buffer.from('ciao ciao'), 'text/plain');
  await b.page.click('#btn-chat-back');
  await expect(a.page.locator('#chat-peer-status')).toContainText('non collegato', { timeout: 20000 });
  await expect(a.page.locator('#pending-attach-name')).toHaveText('seconda.txt');
  await expect(a.page.locator('#pending-attach')).toBeVisible();

  // con la cronologia spenta l'attesa resta solo in memoria
  await a.page.evaluate(() => localStorage.setItem('uriel.history', '0'));
  await a.page.click('#btn-send');
  await expect(a.page.locator('.msg.out .msg-status[data-status="queued"]')).toHaveCount(1);
  await a.page.waitForTimeout(400);
  expect(await disk(a)).toEqual([]);

  // troppi allegati in attesa: lo si dice, senza perdere quello scelto
  for (let i = 0; i < 6; i++) {
    await attach(a, 'pieno' + i + '.bin', noise(5 * 1024 * 1024));
    await a.page.click('#btn-send');
  }
  await expect(a.page.locator('#toast')).toContainText('Troppi allegati in attesa');
  await expect(a.page.locator('#pending-attach-name')).toHaveText('pieno5.bin');
  await a.context.close();
  await b.context.close();
});
