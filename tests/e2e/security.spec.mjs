import { test, expect } from './fixtures.mjs';

/**
 * Test di SICUREZZA eseguiti contro il server reale (dev server su HTTPS).
 * Non provano che l'app sia "sicura in assoluto": verificano che alcune classi
 * di errore comuni NON siano presenti.
 */

test('path traversal: non si esce dalla cartella pubblicata', async ({ page }) => {
  // le varianti percent-encoded sopravvivono alla normalizzazione del client:
  // sono quelle che mettono davvero alla prova il controllo del server
  const tentativi = [
    '/%2e%2e/package.json',
    '/%2e%2e%2fpackage.json',
    '/js/%2e%2e/%2e%2e/package.json',
    '/%2e%2e/certs/localhost-key.pem',
    '/..%2f..%2fserver%2fserver.mjs',
  ];
  for (const percorso of tentativi) {
    const res = await page.request.get(percorso, { failOnStatusCode: false });
    const body = await res.text();
    // mai il contenuto di file fuori da public/ (né la chiave privata TLS!)
    expect(body, percorso).not.toContain('"name": "urielchat"');
    expect(body, percorso).not.toContain('privateKey');
    expect(body, percorso).not.toContain('BEGIN PRIVATE KEY');
    expect(body, percorso).not.toContain('createServer');
  }
});

test('header di sicurezza presenti sulle risposte servite', async ({ page }) => {
  const res = await page.request.get('/');
  const h = res.headers();
  expect(h['content-security-policy']).toContain("default-src 'self'");
  expect(h['content-security-policy']).toContain('wss:');          // bus pubblico
  expect(h['content-security-policy']).toContain("frame-ancestors 'none'");
  expect(h['content-security-policy']).toContain("object-src 'none'");
  expect(h['x-content-type-options']).toBe('nosniff');
  expect(h['x-frame-options']).toBe('DENY');
  expect(h['referrer-policy']).toBe('no-referrer');
  expect(h['strict-transport-security']).toBeTruthy();
});

test('service worker servito come JavaScript (mai come download)', async ({ page }) => {
  const res = await page.request.get('/sw.js');
  expect(res.status()).toBe(200);
  expect(res.headers()['content-type']).toContain('javascript');
});

test('relay: rifiuta id stanza malformati e path traversal', async ({ page }) => {
  for (const percorso of ['/relay/room/%2e%2e%2f%2e%2e%2fpwn', '/relay/room/zzzz', '/relay/room/aaaa']) {
    const res = await page.request.post(percorso, { failOnStatusCode: false });
    expect([400, 404], percorso).toContain(res.status());
  }
});

test('nessun messaggio in chiaro finisce sulla rete: il canale porta solo buste', async ({ page }) => {
  // Lo scambio di rendezvous è cifrato (ECIES): qui si verifica che il codice
  // di un invito NON compaia mai in chiaro nei corpi inviati al canale.
  const intercettati = [];
  const ROOM = 'a'.repeat(32);
  await page.route('**/relay/**', async (route) => {
    const req = route.request();
    const { pathname } = new URL(req.url());
    if (req.method() === 'POST') intercettati.push(req.postData() || '');
    const json = (obj) => route.fulfill({
      status: 200, contentType: 'application/json', body: JSON.stringify(obj),
    });
    // mock fedele del relay: senza id validi il flusso si fermerebbe prima di
    // pubblicare e il test non proverebbe nulla
    if (req.method() === 'POST' && pathname === '/relay/room') return json({ id: ROOM });
    if (req.method() === 'POST' && /^\/relay\/room\/[a-f0-9]{32}$/.test(pathname)) {
      return json({ id: pathname.split('/').pop() });
    }
    if (req.method() === 'POST') return json({ ok: true });      // push / clear
    return route.fulfill({ status: 204, body: '' });             // poll
  });
  await page.goto('/');
  await page.fill('#input-alias', 'Sicurezza');
  await page.click('button:has-text("Crea identità sicura")');
  await page.click('#btn-settings');
  await page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
  await page.fill('#input-relay-url', 'https://localhost:8443/relay');
  await page.locator('#input-relay-url').dispatchEvent('change');
  await page.click('#screen-settings .btn-back');

  // chiave di scambio VERA: una stringa inventata non è un punto valido su
  // curva e farebbe fallire la sigillatura (giustamente)
  const ecdhPub = await page.evaluate(async () => {
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    return Array.from(raw, (b) => b.toString(16).padStart(2, '0')).join('');
  });
  expect(ecdhPub).toMatch(/^04[0-9a-f]{128}$/);

  await page.evaluate((ek) => {
    localStorage.setItem('urielchat-contacts-v1', JSON.stringify([
      { alias: 'X', fingerprint: 'ab'.repeat(32), pk: null, ecdhPub: ek, savedAt: 1 },
    ]));
  }, ecdhPub);
  await page.click('#btn-contacts');
  await page.click('.contact-connect');
  await page.click('#btn-chat-connect');
  await page.waitForTimeout(5000);

  expect(intercettati.length).toBeGreaterThan(0);           // ha davvero inviato qualcosa
  const conCorpo = intercettati.filter((c) => c.length > 0);
  expect(conCorpo.length).toBeGreaterThan(0);              // ...e almeno uno con un payload
  for (const corpo of intercettati) {
    expect(corpo).not.toContain('UC3I.');                   // nessun invito in chiaro
    expect(corpo).not.toContain('UCR1.');                   // nessuno squillo in chiaro
    expect(corpo).not.toContain('v=0');                     // nessun SDP in chiaro
  }
  // i corpi inviati contengono SOLO buste cifrate
  for (const corpo of conCorpo) expect(corpo).toContain('UCB2.');
});