import { test, expect } from '../e2e/fixtures.mjs';

/**
 * TEST LIVE (richiede Internet): riconnessione di due contatti salvati
 * utilizzando il percorso di DEFAULT, cioè il **bus pubblico** MQTT.
 * Nessun relay configurato: se questo test passa, per l'utente non c'è
 * davvero nulla da installare.
 */
async function openDevice(browser, alias) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  await page.goto('/');
  await page.evaluate(async () => {
    if ('serviceWorker' in navigator) {
      for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister();
    }
  });
  await page.reload({ force: true });
  await page.fill('#input-alias', alias);
  await page.click('button:has-text("Crea identità sicura")');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  return { context, page };
}

/** identità: impronta + chiave di scambio (NESSUN relay configurato). */
async function readIdentity(page) {
  await page.click('#btn-settings');
  const fingerprint = (await page.textContent('#settings-fingerprint')).trim();
  const ecdhPub = (await page.textContent('#settings-ecdh')).trim();
  expect(fingerprint).toMatch(/^[0-9a-f]{64}$/);
  expect(ecdhPub).toMatch(/^04[0-9a-f]{128}$/);
  await expect(page.locator('#relay-state')).toContainText('BUS PUBBLICO', { timeout: 5000 });
  await page.click('#screen-settings .btn-back');
  return { fingerprint, ecdhPub };
}

async function saveContactAndCall(page, alias, fingerprint, ecdhPub) {
  await page.evaluate(([a, fp, ek]) => {
    localStorage.setItem('urielchat-contacts-v1',
      JSON.stringify([{ alias: a, fingerprint: fp, pk: null, ecdhPub: ek, savedAt: Date.now() }]));
  }, [alias, fingerprint, ecdhPub]);
  await page.click('#btn-contacts');
  await page.click('.contact-item button:text-is("Collegati (senza QR)")');
  await expect(page.locator('#screen-call')).toHaveClass(/active/);
}

test('BUS PUBBLICO: due contatti si connettono senza QR e senza alcuna configurazione', async ({ browser }) => {
  test.slow();
  const alice = await openDevice(browser, 'LiveA');
  const bob = await openDevice(browser, 'LiveB');

  const idAlice = await readIdentity(alice.page);
  const idBob = await readIdentity(bob.page);

  await saveContactAndCall(alice.page, 'LiveB', idBob.fingerprint, idBob.ecdhPub);
  await saveContactAndCall(bob.page, 'LiveA', idAlice.fingerprint, idAlice.ecdhPub);

  for (const [dev, peer] of [[alice, 'LiveB'], [bob, 'LiveA']]) {
    await expect(dev.page.locator('#screen-chat')).toHaveClass(/active/, { timeout: 90000 });
    await expect(dev.page.locator('#chat-peer-name')).toHaveText(peer);
  }

  await alice.page.fill('#input-message', 'live-bus-e2e');
  await alice.page.click('#form-compose button[type="submit"]');
  await expect(bob.page.locator('#chat-log')).toContainText('live-bus-e2e', { timeout: 30000 });

  await alice.context.close();
  await bob.context.close();
});