import { test, expect } from './fixtures.mjs';

/**
 * E2E: regressioni emerse dall'audit (interfaccia e flussi).
 *  - il wipe cancella anche contatti e impostazioni (non solo IndexedDB);
 *  - la scelta STUN sopravvive al ricaricamento;
 *  - tornando indietro da "Unisciti" la fotocamera si spegne;
 *  - se il contatto chiude la chat, l'altro non resta in una chat "morta":
 *    può scrivere (parte un nuovo avviso) e riceve di nuovo gli squilli.
 */

const RELAY_URL = 'https://localhost:8443/relay';

async function onboard(page, alias) {
  await page.fill('#input-alias', alias);
  await page.click('button:has-text("Crea identità sicura")');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
}

async function openDevice(browser, alias) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true, permissions: ['camera'] });
  const page = await context.newPage();
  await page.goto('/');
  await page.evaluate(async () => {
    if ('serviceWorker' in navigator) {
      for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister();
    }
  });
  await page.reload({ force: true });
  await onboard(page, alias);
  return { context, page };
}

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

async function saveContactAndReload(page, alias, fingerprint, ecdhPub) {
  await page.evaluate(([a, fp, ek]) => {
    localStorage.setItem('urielchat-contacts-v1', JSON.stringify(
      [{ alias: a, fingerprint: fp, pk: null, ecdhPub: ek, savedAt: Date.now() }]));
    localStorage.setItem('urielchat-ring-v1', '1');
  }, [alias, fingerprint, ecdhPub]);
  await page.reload({ force: true });
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
}

test('wipe: spariscono anche contatti e impostazioni, non solo le chiavi', async ({ page }) => {
  await onboard(page, 'Wipe');
  await page.evaluate(() => {
    localStorage.setItem('urielchat-contacts-v1', JSON.stringify(
      [{ alias: 'Vecchio', fingerprint: 'a'.repeat(64), pk: null, ecdhPub: null, savedAt: 1 }]));
    localStorage.setItem('urielchat-stun-v1', '1');
    localStorage.setItem('altro-sito', 'resta');   // chiavi non nostre: intatte
  });
  await page.click('#btn-settings');
  await page.click('#btn-wipe');
  await expect(page.locator('#uc-modal')).toBeVisible();
  await page.click('#uc-modal-ok');
  await expect(page.locator('#screen-onboarding')).toHaveClass(/active/, { timeout: 15000 });
  const rimasto = await page.evaluate(() => Object.keys(localStorage));
  expect(rimasto.filter((k) => k.startsWith('urielchat-'))).toEqual([]);
  expect(rimasto).toContain('altro-sito');

  // la nuova identità non eredita la rubrica di quella vecchia
  await onboard(page, 'Nuovo');
  await page.click('#btn-contacts');
  await expect(page.locator('#contacts-empty')).toBeVisible();
});

test('STUN: la scelta resta dopo il ricaricamento', async ({ page }) => {
  await onboard(page, 'Stun');
  await page.click('#btn-settings');
  await page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
  await expect(page.locator('#toggle-stun')).toBeChecked();
  await page.locator('#toggle-stun').uncheck({ force: true });
  await page.reload({ force: true });
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  await page.click('#btn-settings');
  await page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
  await expect(page.locator('#toggle-stun')).not.toBeChecked();
});

test('indietro da "Unisciti": la fotocamera si spegne', async ({ page }) => {
  // fotocamera finta (canvas animato): in headless non ce n'è una vera, e
  // senza stream il test passerebbe comunque
  await page.addInitScript(() => {
    navigator.mediaDevices.getUserMedia = async () => {
      const c = document.createElement('canvas');
      c.width = 320; c.height = 240;
      const ctx = c.getContext('2d');
      setInterval(() => { ctx.fillStyle = '#' + Math.floor(Math.random() * 0xffffff).toString(16).padStart(6, '0'); ctx.fillRect(0, 0, 320, 240); }, 50);
      return c.captureStream(20);
    };
    window.__streams = [];
    const orig = navigator.mediaDevices.getUserMedia;
    navigator.mediaDevices.getUserMedia = async (...a) => { const s = await orig(...a); window.__streams.push(s); return s; };
  });
  await page.reload({ force: true });
  await onboard(page, 'Cam');
  await page.click('#btn-join');
  await expect(page.locator('#screen-join')).toHaveClass(/active/);
  await expect.poll(() => page.evaluate(() => window.__streams.length), { timeout: 10000 }).toBeGreaterThan(0);
  await page.click('#screen-join .btn-back');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  // OGNI stream aperto dall'app deve avere le tracce ferme
  await expect.poll(() => page.evaluate(() => window.__streams
    .flatMap((s) => s.getTracks()).filter((t) => t.readyState === 'live').length)).toBe(0);
});

test('URL del relay non valido: non viene salvato (niente ripiego silenzioso)', async ({ page }) => {
  await onboard(page, 'Relay');
  await page.click('#btn-settings');
  await page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
  await page.fill('#input-relay-url', 'http://in-chiaro.example');
  await page.locator('#input-relay-url').dispatchEvent('change');
  await expect(page.locator('#relay-state')).toContainText('✗');
  expect(await page.evaluate(() => localStorage.getItem('urielchat-relay-v1'))).toBeNull();
});

test('il contatto chiude la chat: niente chat "morta", e lo squillo successivo arriva', async ({ browser }) => {
  const alice = await openDevice(browser, 'Alice9');
  const bob = await openDevice(browser, 'Bob9');
  const idAlice = await readIdentityAndSetRelay(alice.page);
  const idBob = await readIdentityAndSetRelay(bob.page);
  await saveContactAndReload(alice.page, 'Bob9', idBob.fingerprint, idBob.ecdhPub);
  await saveContactAndReload(bob.page, 'Alice9', idAlice.fingerprint, idAlice.ecdhPub);

  await alice.page.click('#btn-contacts');
  await alice.page.click('.contact-connect');
  await alice.page.click('#btn-chat-connect');
  await expect(bob.page.locator('#call-banner')).toBeVisible({ timeout: 60000 });
  await bob.page.click('#btn-ring-answer');
  for (const dev of [alice.page, bob.page]) {
    await expect(dev.locator('#screen-chat')).toHaveClass(/active/, { timeout: 60000 });
    await expect(dev.locator('#chat-log')).toContainText('Chat cifrata end-to-end', { timeout: 60000 });
  }

  // SOLO Alice esce: Bob resta nella chat
  await alice.page.click('#btn-chat-back');
  await expect(bob.page.locator('#chat-log')).toContainText('si è disconnesso', { timeout: 20000 });
  // contatto salvato: la chat resta scrivibile, e scrivere lo avviserebbe di nuovo
  await expect(bob.page.locator('#input-message')).toBeEnabled();
  await expect(bob.page.locator('#chat-peer-status')).toContainText('non collegato');
  await expect(bob.page.locator('#btn-chat-connect')).toBeVisible();

  // Alice richiama: Bob, ancora su quella chat, deve vedere lo squillo
  await alice.page.click('#btn-contacts');
  await alice.page.click('.contact-connect');
  await alice.page.click('#btn-chat-connect');
  await expect(bob.page.locator('#call-banner')).toBeVisible({ timeout: 60000 });
  await expect(bob.page.locator('#call-banner-text')).toContainText('Alice9');

  await alice.context.close();
  await bob.context.close();
});

test('tasto indietro di sistema: torna alla schermata precedente, non esce dall app', async ({ page }) => {
  await onboard(page, 'Back');
  const back = () => page.evaluate(() => new Promise((r) => {
    window.addEventListener('popstate', () => setTimeout(r, 50), { once: true });
    history.back();
  }));

  // Impostazioni -> indietro -> Home
  await page.click('#btn-settings');
  await expect(page.locator('#screen-settings')).toHaveClass(/active/);
  await back();
  await expect(page.locator('#screen-home')).toHaveClass(/active/);

  // Contatti -> indietro -> Home (la guardia si riarma ad ogni uscita dalla Home)
  await page.click('#btn-contacts');
  await expect(page.locator('#screen-contacts')).toHaveClass(/active/);
  await back();
  await expect(page.locator('#screen-home')).toHaveClass(/active/);

  // tornati in Home con la freccia ‹ dell'app: nessuna voce di guardia avanzata,
  // quindi il prossimo "indietro" di sistema esce davvero (non viene sprecato)
  await page.click('#btn-settings');
  await page.click('#screen-settings .btn-back');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  await page.waitForTimeout(200);
  expect(await page.evaluate(() => history.state?.uc)).toBe('base');
});

test('"Completa" funziona anche se la fotocamera non si apre (permesso in attesa)', async ({ browser }) => {
  // REGRESSIONE vista sul sito pubblicato: il pulsante veniva collegato solo
  // dopo l'apertura della fotocamera; con il popup del permesso ancora aperto
  // il click andava perso e la chat non si apriva mai ("timeout connessione").
  const a = await openDevice(browser, 'HostLento');
  const b = await openDevice(browser, 'Joiner');
  await a.page.evaluate(() => {
    navigator.mediaDevices.getUserMedia = () => new Promise(() => {});   // mai risolta
  });
  await a.page.click('#btn-host');
  await expect(a.page.locator('#host-code-text')).toHaveValue(/^UC3I\./, { timeout: 15000 });
  const invite = await a.page.locator('#host-code-text').inputValue();
  await b.page.click('#btn-join');
  await b.page.click('#tab-paste');
  await b.page.fill('#input-invite', invite);
  await b.page.click('#btn-accept-invite');
  await b.page.waitForFunction(() => document.querySelector('#host-code-text').value.startsWith('UC3A.'), { timeout: 15000 });
  const answer = await b.page.locator('#host-code-text').inputValue();
  await a.page.fill('#input-answer', answer);
  await a.page.click('#btn-complete-answer');
  for (const dev of [a.page, b.page]) {
    await expect(dev.locator('#screen-chat')).toHaveClass(/active/, { timeout: 30000 });
  }
  await a.context.close();
  await b.context.close();
});

test('indietro di sistema con un codice in attesa: chiede conferma e non chiude la sessione', async ({ browser }) => {
  // REGRESSIONE: si preme "indietro" per passare a WhatsApp e mandare il codice;
  // il gesto chiudeva la sessione in attesa e l'altro andava in timeout.
  const a = await openDevice(browser, 'HostBack');
  const b = await openDevice(browser, 'JoinBack');
  await a.page.click('#btn-host');
  await expect(a.page.locator('#host-code-text')).toHaveValue(/^UC3I\./, { timeout: 15000 });
  const invite = await a.page.locator('#host-code-text').inputValue();

  await a.page.evaluate(() => { history.back(); });
  await expect(a.page.locator('#uc-modal')).toBeVisible({ timeout: 5000 });
  await expect(a.page.locator('#uc-modal-msg')).toContainText('ANNULLATO');
  await a.page.click('#uc-modal-cancel');   // "No, non annullare"
  await expect(a.page.locator('#screen-host')).toHaveClass(/active/);

  // la sessione è ancora viva: l'accoppiamento va a buon fine
  await b.page.click('#btn-join');
  await b.page.click('#tab-paste');
  await b.page.fill('#input-invite', invite);
  await b.page.click('#btn-accept-invite');
  await b.page.waitForFunction(() => document.querySelector('#host-code-text').value.startsWith('UC3A.'), { timeout: 15000 });
  const answer = await b.page.locator('#host-code-text').inputValue();
  // la risposta arriva anche da sola: se la chat si è già aperta il pulsante non c'è più
  await a.page.evaluate((code) => {
    if (!document.getElementById('screen-host').classList.contains('active')) return;
    document.getElementById('input-answer').value = code;
    document.getElementById('btn-complete-answer').click();
  }, answer);
  for (const dev of [a.page, b.page]) {
    await expect(dev.locator('#screen-chat')).toHaveClass(/active/, { timeout: 30000 });
  }

  await a.context.close();
  await b.context.close();
});
