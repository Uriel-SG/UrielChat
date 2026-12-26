import { test, expect } from './fixtures.mjs';

/**
 * E2E: squillo/notifica ai contatti salvati.
 *
 * B resta in Home senza premere nulla: quando A chiama, B deve ACCORGERSENE
 * (banner "ti sta chiamando") e poter rispondere. Si usa il relay locale del
 * dev server, quindi il test resta offline e deterministico.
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

/** configura il canale e legge la propria identità (impronta + chiave scambio) */
async function readIdentityAndSetRelay(page) {
  await page.click('#btn-settings');
  await page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
  const fingerprint = (await page.textContent('#settings-fingerprint')).trim();
  const ecdhPub = (await page.textContent('#settings-ecdh')).trim();
  await page.fill('#input-relay-url', RELAY_URL);
  await page.locator('#input-relay-url').dispatchEvent('change');
  await expect(page.locator('#relay-state')).toContainText('✓', { timeout: 15000 });
  await page.click('#screen-settings .btn-back');
  return { fingerprint, ecdhPub };
}

/** salva il contatto e RIAVVIA l'app: l'ascolto parte con i contatti già in elenco */
async function saveContactAndReload(page, alias, fingerprint, ecdhPub) {
  await page.evaluate(([a, fp, ek]) => {
    localStorage.setItem('urielchat-contacts-v1', JSON.stringify(
      [{ alias: a, fingerprint: fp, pk: null, ecdhPub: ek, savedAt: Date.now() }]));
    localStorage.setItem('urielchat-ring-v1', '1');
  }, [alias, fingerprint, ecdhPub]);
  await page.reload({ force: true });
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
}

test('chi riceve vede il banner "ti sta chiamando" e può rispondere', async ({ browser }) => {
  const alice = await openDevice(browser, 'Alice');
  const bob = await openDevice(browser, 'Bob');

  const idAlice = await readIdentityAndSetRelay(alice.page);
  const idBob = await readIdentityAndSetRelay(bob.page);

  await saveContactAndReload(alice.page, 'Bob', idBob.fingerprint, idBob.ecdhPub);
  await saveContactAndReload(bob.page, 'Alice', idAlice.fingerprint, idAlice.ecdhPub);

  // A chiama; B non tocca nulla e deve ricevere lo squillo
  await alice.page.click('#btn-contacts');
  await alice.page.click('.contact-connect');
  await alice.page.click('#btn-chat-connect');
  await expect(alice.page.locator('#screen-chat')).toHaveClass(/active/);

  await expect(bob.page.locator('#call-banner')).toBeVisible({ timeout: 60000 });
  await expect(bob.page.locator('#call-banner-text')).toContainText('Alice');

  // B risponde: la chat si apre su entrambi
  await bob.page.click('#btn-ring-answer');
  await expect(bob.page.locator('#call-banner')).toBeHidden();
  for (const [dev, peer] of [[alice, 'Bob'], [bob, 'Alice']]) {
    await expect(dev.page.locator('#screen-chat')).toHaveClass(/active/, { timeout: 60000 });
    await expect(dev.page.locator('#chat-peer-name')).toHaveText(peer);
    await expect(dev.page.locator('#chat-log')).toContainText('Chat cifrata end-to-end', { timeout: 60000 });
  }

  await alice.context.close();
  await bob.context.close();
});

test('"Ignora" chiude il banner senza aprire nulla', async ({ browser }) => {
  const alice = await openDevice(browser, 'Alice2');
  const bob = await openDevice(browser, 'Bob2');

  const idAlice = await readIdentityAndSetRelay(alice.page);
  const idBob = await readIdentityAndSetRelay(bob.page);

  await saveContactAndReload(alice.page, 'Bob2', idBob.fingerprint, idBob.ecdhPub);
  await saveContactAndReload(bob.page, 'Alice2', idAlice.fingerprint, idAlice.ecdhPub);

  await alice.page.click('#btn-contacts');
  await alice.page.click('.contact-connect');
  await alice.page.click('#btn-chat-connect');

  await expect(bob.page.locator('#call-banner')).toBeVisible({ timeout: 60000 });
  await bob.page.click('#btn-ring-ignore');
  await expect(bob.page.locator('#call-banner')).toBeHidden();
  await expect(bob.page.locator('#screen-chat')).not.toHaveClass(/active/);
  // B resta in Home, padrone della situazione
  await expect(bob.page.locator('#screen-home')).toHaveClass(/active/);

  await alice.context.close();
  await bob.context.close();
});

test('seconda chiamata dopo aver chiuso la chat: lo squillo torna', async ({ browser }) => {
  // REGRESSIONE segnalata dall'utente: dopo una sessione, pur con l'app aperta,
  // le chiamate successive non arrivavano più (serviva ricaricare la pagina).
  const alice = await openDevice(browser, 'Alice4');
  const bob = await openDevice(browser, 'Bob4');

  const idAlice = await readIdentityAndSetRelay(alice.page);
  const idBob = await readIdentityAndSetRelay(bob.page);
  await saveContactAndReload(alice.page, 'Bob4', idBob.fingerprint, idBob.ecdhPub);
  await saveContactAndReload(bob.page, 'Alice4', idAlice.fingerprint, idAlice.ecdhPub);

  // --- primo giro: chiamata, risposta, chat ---
  await alice.page.click('#btn-contacts');
  await alice.page.click('.contact-connect');
  await alice.page.click('#btn-chat-connect');
  await expect(bob.page.locator('#call-banner')).toBeVisible({ timeout: 60000 });
  await bob.page.click('#btn-ring-answer');
  for (const dev of [alice.page, bob.page]) {
    await expect(dev.locator('#screen-chat')).toHaveClass(/active/, { timeout: 60000 });
    await expect(dev.locator('#chat-log')).toContainText('Chat cifrata end-to-end', { timeout: 60000 });
  }

  // --- si chiude la chat su entrambi (l'app resta aperta) ---
  await bob.page.click('#btn-chat-back');
  await alice.page.click('#btn-chat-back');
  await expect(bob.page.locator('#screen-home')).toHaveClass(/active/);

  // --- secondo giro: la chiamata DEVE arrivare di nuovo ---
  await alice.page.click('#btn-contacts');
  await alice.page.click('.contact-connect');
  await alice.page.click('#btn-chat-connect');
  await expect(bob.page.locator('#call-banner')).toBeVisible({ timeout: 60000 });
  await expect(bob.page.locator('#call-banner-text')).toContainText('Alice4');

  await alice.context.close();
  await bob.context.close();
});

test('senza ascolto attivo non arriva alcuno squillo', async ({ browser }) => {
  const alice = await openDevice(browser, 'Alice3');
  const bob = await openDevice(browser, 'Bob3');

  const idAlice = await readIdentityAndSetRelay(alice.page);
  const idBob = await readIdentityAndSetRelay(bob.page);

  await saveContactAndReload(alice.page, 'Bob3', idBob.fingerprint, idBob.ecdhPub);
  // B disattiva l'ascolto prima di ricaricare
  await bob.page.evaluate(([fp, ek]) => {
    localStorage.setItem('urielchat-contacts-v1', JSON.stringify(
      [{ alias: 'Alice3', fingerprint: fp, pk: null, ecdhPub: ek, savedAt: Date.now() }]));
    localStorage.setItem('urielchat-ring-v1', '0');
  }, [idAlice.fingerprint, idAlice.ecdhPub]);
  await bob.page.reload({ force: true });
  await expect(bob.page.locator('#screen-home')).toHaveClass(/active/);

  await alice.page.click('#btn-contacts');
  await alice.page.click('.contact-connect');
  await alice.page.click('#btn-chat-connect');

  // nessuno squillo: si dà tempo perché un eventuale falso positivo compaia
  await bob.page.waitForTimeout(8000);
  await expect(bob.page.locator('#call-banner')).toBeHidden();
  await expect(bob.page.locator('#screen-chat')).not.toHaveClass(/active/);

  await alice.context.close();
  await bob.context.close();
});

test('ritorno in primo piano: l\'ascolto viene verificato e lo squillo arriva ancora', async ({ browser }) => {
  // REGRESSIONE segnalata dall'utente: dopo un periodo in background le
  // chiamate non arrivavano più (socket "half-open", nessun onclose). Al
  // ritorno in primo piano il canale deve essere verificato e, se serve,
  // riaperto — senza però rompere un ascolto già sano.
  const alice = await openDevice(browser, 'Alice5');
  const bob = await openDevice(browser, 'Bob5');

  const idAlice = await readIdentityAndSetRelay(alice.page);
  const idBob = await readIdentityAndSetRelay(bob.page);
  await saveContactAndReload(alice.page, 'Bob5', idBob.fingerprint, idBob.ecdhPub);
  await saveContactAndReload(bob.page, 'Alice5', idAlice.fingerprint, idAlice.ecdhPub);

  // simula "app in background e poi di nuovo davanti": è l'evento che deve
  // far scattare la verifica del canale
  await bob.page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
    document.dispatchEvent(new Event('visibilitychange'));
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
    document.dispatchEvent(new Event('visibilitychange'));
    window.dispatchEvent(new Event('online'));
    window.dispatchEvent(new Event('focus'));
  });

  await alice.page.click('#btn-contacts');
  await alice.page.click('.contact-connect');
  await alice.page.click('#btn-chat-connect');
  await expect(bob.page.locator('#call-banner')).toBeVisible({ timeout: 60000 });
  await expect(bob.page.locator('#call-banner-text')).toContainText('Alice5');

  // e la chiamata si completa davvero
  await bob.page.click('#btn-ring-answer');
  for (const dev of [alice.page, bob.page]) {
    await expect(dev.locator('#screen-chat')).toHaveClass(/active/, { timeout: 60000 });
    await expect(dev.locator('#chat-log')).toContainText('Chat cifrata end-to-end', { timeout: 60000 });
  }

  await alice.context.close();
  await bob.context.close();
});
