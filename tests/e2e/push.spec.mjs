import { test, expect } from './fixtures.mjs';

/**
 * E2E: notifiche AD APP CHIUSA (opzionale).
 *
 * Il browser dei test non ha un servizio push reale, quindi si finge il
 * `pushManager` (la sottoscrizione) e si intercetta la chiamata al server: ciò
 * che si verifica qui è il comportamento dell'APP —
 *  - la funzione è SPENTA di default e la spiegazione è esplicita (privacy);
 *  - attivandola si sottoscrive e si registra sul server;
 *  - al server NON viene mai mandato il token in chiaro né alcuna chiave.
 */
const PUSH_URL = 'https://localhost:8443/push';   // dev server: stesso modulo del Worker
const VAPID = 'BES0YsXVF16eAivFzMoghFvxqjJJVXdwJivfvChaR0scb8nJWJIwYZcuRn_hxT_G73SH_KIYaMG28_3bQm3ydR0';

/** Dispositivo con `pushManager`, service worker e notifiche finti. */
async function openDeviceWithPush(browser) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  await context.grantPermissions(['notifications'], { origin: 'https://localhost:8443' });
  const page = await context.newPage();
  await page.addInitScript(() => {
    const sub = {
      toJSON: () => ({
        endpoint: 'https://fcm.googleapis.com/fcm/send/e2e-test',
        keys: { p256dh: 'p'.repeat(40), auth: 'a'.repeat(20) },
      }),
      unsubscribe: async () => true,
    };
    const manager = {
      getSubscription: async () => null,
      subscribe: async (opts) => {
        window.__pushOpts = { userVisibleOnly: opts.userVisibleOnly, keyLen: opts.applicationServerKey?.length };
        return sub;
      },
    };
    // Il service worker NON si attiva in questo ambiente (certificato
    // self-signed): si fornisce una registrazione finta, così il test verifica
    // la logica dell'app e non l'infrastruttura del dev server.
    const fakeReg = { pushManager: manager, showNotification: async () => {} };
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: {
        ready: Promise.resolve(fakeReg),
        register: async () => fakeReg,
        controller: null,
        getRegistrations: async () => [],
        addEventListener() {},
      },
    });
    Object.defineProperty(Notification, 'permission', { configurable: true, get: () => 'granted' });
    Notification.requestPermission = async () => 'granted';
  });
  await page.goto('/');
  await page.fill('#input-alias', 'PushTester');
  await page.click('button:has-text("Crea identità sicura")');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  return { context, page };
}

test('la funzione è spenta di default e la spiegazione dice cosa comporta', async ({ browser }) => {
  const dev = await openDeviceWithPush(browser);
  await dev.page.click('#btn-settings');
  await dev.page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
  await expect(dev.page.locator('#screen-settings')).toHaveClass(/active/);
  await expect(dev.page.locator('#toggle-push')).not.toBeChecked();
  const gruppo = dev.page.locator('#push-state');
  await expect(gruppo).toContainText('spenta');
  await expect(dev.page.locator('#screen-settings')).toContainText('Spento di default');
  await expect(dev.page.locator('#screen-settings')).toContainText('mai i');
  await expect(dev.page.locator('#screen-settings')).toContainText('chi vuole raggiungere chi e quando');
  // nessun server contattato finché è spenta
  await expect(dev.page.locator('#input-push-url')).toHaveValue('');
  await dev.context.close();
});

test('attivandola si registra sul server, senza mandare mai il token in chiaro', async ({ browser }) => {
  const dev = await openDeviceWithPush(browser);

  // un contatto salvato con chiave di scambio VERA: senza, non c'è nulla da registrare
  const ecdhPub = await dev.page.evaluate(async () => {
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    return Array.from(raw, (b) => b.toString(16).padStart(2, '0')).join('');
  });
  await dev.page.evaluate((key) => {
    localStorage.setItem('urielchat-contacts-v1', JSON.stringify(
      [{ alias: 'Bob', fingerprint: 'f'.repeat(64), pk: null, ecdhPub: key, savedAt: Date.now() }]));
    localStorage.setItem('urielchat-ring-v1', '0');   // nessuno squillo in questo test
  }, ecdhPub);
  await dev.page.reload({ force: true });
  await expect(dev.page.locator('#screen-home')).toHaveClass(/active/);

  // intercetta la registrazione: si guarda il corpo inviato
  let corpo = null;
  await dev.page.route('**/push/register', async (route) => {
    corpo = JSON.parse(route.request().postData() || '{}');
    await route.fulfill({ status: 200, contentType: 'application/json', body: '{"ok":true,"count":1}' });
  });
  await dev.page.route('**/push/health', (route) => route.fulfill({
    status: 200, contentType: 'application/json', body: '{"ok":true,"persistent":false,"vapid":true}',
  }));

  await dev.page.click('#btn-settings');
  await dev.page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
  await dev.page.fill('#input-push-url', PUSH_URL);
  await dev.page.locator('#input-push-url').dispatchEvent('change');
  await dev.page.fill('#input-push-vapid', VAPID);
  await dev.page.locator('#input-push-vapid').dispatchEvent('change');
  await dev.page.click('#toggle-push');

  await expect(dev.page.locator('#push-state')).toContainText('✓', { timeout: 15000 });
  await expect(dev.page.locator('#toggle-push')).toBeChecked();

  expect(corpo).toBeTruthy();
  expect(Array.isArray(corpo.hashes)).toBe(true);
  expect(corpo.hashes.length).toBe(1);
  expect(corpo.hashes[0]).toMatch(/^[a-f0-9]{64}$/);
  expect(corpo.subscription.endpoint).toContain('fcm.googleapis.com');
  // privacy: al server non va MAI il token, né chiavi, né impronte
  const inviato = JSON.stringify(corpo);
  expect(inviato).not.toContain('token');
  expect(inviato).not.toContain('ecdh');
  expect(inviato).not.toContain('fingerprint');
  // e la sottoscrizione è stata fatta come richiede la specifica Web Push
  const opts = await dev.page.evaluate(() => window.__pushOpts);
  expect(opts.userVisibleOnly).toBe(true);
  expect(opts.keyLen).toBe(65);

  await dev.context.close();
});
