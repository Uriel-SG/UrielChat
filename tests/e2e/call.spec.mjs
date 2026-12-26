import { test, expect } from './fixtures.mjs';

/**
 * E2E: richiamo di un contatto salvato SENZA QR.
 * Due contesti separati = due dispositivi con identità e storage indipendenti.
 * Nel test si usa il relay locale montato dal dev server su /relay (stesso
 * modulo del Worker Cloudflare); in produzione il default è il bus pubblico.
 *
 * Per richiamare senza QR servono DUE cose di ciascun contatto:
 * l'impronta (indirizzo della stanza) e la chiave pubblica ECDH (per cifrare
 * le buste di rendezvous). Entrambe si acquisiscono durante una connessione.
 */

const RELAY_URL = 'https://localhost:8443/relay';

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

/** identità (impronta + chiave di scambio) e configurazione del canale. */
async function readIdentityAndSetRelay(page) {
  await page.click('#btn-settings');
  await page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
  const fingerprint = (await page.textContent('#settings-fingerprint')).trim();
  const ecdhPub = (await page.textContent('#settings-ecdh')).trim();
  expect(fingerprint).toMatch(/^[0-9a-f]{64}$/);
  expect(ecdhPub).toMatch(/^04[0-9a-f]{128}$/);
  await page.fill('#input-relay-url', RELAY_URL);
  await page.locator('#input-relay-url').dispatchEvent('change');
  await expect(page.locator('#relay-state')).toContainText('✓', { timeout: 15000 });
  await page.click('#screen-settings .btn-back');
  return { fingerprint, ecdhPub };
}

async function saveContactAndCall(page, alias, fingerprint, ecdhPub) {
  await page.evaluate(([a, fp, ek]) => {
    localStorage.setItem('urielchat-contacts-v1',
      JSON.stringify([{ alias: a, fingerprint: fp, pk: null, ecdhPub: ek, savedAt: Date.now() }]));
  }, [alias, fingerprint, ecdhPub]);
  await page.click('#btn-contacts');
  await expect(page.locator('.contact-item .name')).toHaveText(alias);
  await page.click('.contact-connect');
  await page.click('#btn-chat-connect');
  await expect(page.locator('#screen-chat')).toHaveClass(/active/);
}

test('due contatti salvati si collegano senza QR e si scambiano un messaggio', async ({ browser }) => {
  const alice = await openDevice(browser, 'Alice');
  const bob = await openDevice(browser, 'Bob');

  const idAlice = await readIdentityAndSetRelay(alice.page);
  const idBob = await readIdentityAndSetRelay(bob.page);
  expect(idAlice.fingerprint).not.toEqual(idBob.fingerprint);

  // entrambi premono "Collegati": nessuno scambia QR
  await saveContactAndCall(alice.page, 'Bob', idBob.fingerprint, idBob.ecdhPub);
  await saveContactAndCall(bob.page, 'Alice', idAlice.fingerprint, idAlice.ecdhPub);

  // chat aperta su entrambi i lati, con il nome giusto e lo scudo verificato
  for (const [dev, peer] of [[alice, 'Bob'], [bob, 'Alice']]) {
    await expect(dev.page.locator('#screen-chat')).toHaveClass(/active/, { timeout: 60000 });
    await expect(dev.page.locator('#chat-peer-name')).toHaveText(peer);
    await expect(dev.page.locator('#chat-warn')).toBeHidden();
    await expect(dev.page.locator('#chat-log')).toContainText('impronta identica a quella salvata', { timeout: 60000 });
  }
  await expect(alice.page.locator('.shield')).toHaveClass(/verified/);
  await expect(bob.page.locator('.shield')).toHaveClass(/verified/);

  // messaggio E2E: A -> B
  await alice.page.fill('#input-message', 'segreto-p2p-42');
  await alice.page.click('#form-compose button[type="submit"]');
  await expect(bob.page.locator('#chat-log')).toContainText('segreto-p2p-42', { timeout: 20000 });

  // e ritorno: B -> A
  await bob.page.fill('#input-message', 'ricevuto-forte-e-chiaro');
  await bob.page.click('#form-compose button[type="submit"]');
  await expect(alice.page.locator('#chat-log')).toContainText('ricevuto-forte-e-chiaro', { timeout: 20000 });

  // chiudi chat su Alice -> rewind blu cliccabile nella scheda del contatto -> apre cronologia cifrata e la svuota
  await alice.page.click('#btn-chat-back');
  await expect(alice.page.locator('#screen-home')).toHaveClass(/active/);
  await alice.page.click('#btn-contacts');
  const rewindBtn = alice.page.locator('.contact-item .contact-history-btn');
  await expect(rewindBtn).toHaveClass(/has-history/, { timeout: 10000 });
  await expect(rewindBtn).toBeEnabled();
  await rewindBtn.click();
  await expect(alice.page.locator('#screen-history')).toHaveClass(/active/);
  await expect(alice.page.locator('#history-peer-name')).toHaveText('Bob');
  await expect(alice.page.locator('#history-log')).toContainText('segreto-p2p-42');
  await expect(alice.page.locator('#history-log')).toContainText('ricevuto-forte-e-chiaro');

  await alice.page.click('#btn-history-clear');
  await alice.page.click('#uc-modal-ok');
  await expect(alice.page.locator('#history-log')).not.toContainText('segreto-p2p-42');
  await alice.page.click('#screen-history .btn-back');
  await expect(alice.page.locator('#screen-contacts')).toHaveClass(/active/);
  await expect(alice.page.locator('.contact-item .contact-history-btn')).toBeDisabled();

  await alice.context.close();
  await bob.context.close();
});

test('contatto senza chiave di scambio: "Apri chat" è disattivato (serve un QR una volta)', async ({ page }) => {
  await page.fill('#input-alias', 'Solo');
  await page.click('button:has-text("Crea identità sicura")');
  await page.evaluate(() => {
    localStorage.setItem('urielchat-contacts-v1', JSON.stringify(
      [{ alias: 'Vecchio', fingerprint: 'ab'.repeat(32), pk: null, ecdhPub: null, savedAt: Date.now() }]));
  });
  await page.click('#btn-contacts');
  await expect(page.locator('.contact-item button:text-is("Apri chat")')).toBeDisabled();
  await expect(page.locator('.contact-item .contact-history-btn')).toBeDisabled();
  await expect(page.locator('#screen-call')).not.toHaveClass(/active/);
});

test('identità non corrispondente: la chat non si apre', async ({ page }) => {
  // contatto salvato con impronta fittizia ma chiave di scambio valida: il
  // canale è pronto, ma nessun dispositivo reale avrà mai quell'impronta
  // -> nessuna chat e ritorno ai contatti annullando.
  await page.fill('#input-alias', 'Guardia');
  await page.click('button:has-text("Crea identità sicura")');
  const id = await readIdentityAndSetRelay(page);
  await page.evaluate(([fp, ek]) => {
    localStorage.setItem('urielchat-contacts-v1', JSON.stringify(
      [{ alias: 'Impostore', fingerprint: fp, pk: null, ecdhPub: ek, savedAt: Date.now() }]));
  }, ['cd'.repeat(32), id.ecdhPub]);
  await page.click('#btn-contacts');
  await page.click('.contact-connect');
  await page.click('#btn-chat-connect');
  await expect(page.locator('#screen-chat')).toHaveClass(/active/);
  // nessuno risponde: mai una connessione cifrata aperta
  await expect(page.locator('#chat-log')).not.toContainText('Chat cifrata end-to-end', { timeout: 5000 });
  await page.click('#btn-chat-back');
  await expect(page.locator('#screen-contacts')).toHaveClass(/active/);
});