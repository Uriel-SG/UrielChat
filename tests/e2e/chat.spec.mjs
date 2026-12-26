import { test, expect } from './fixtures.mjs';

const ALIAS_A = 'Alice';
const ALIAS_B = 'Bob';
const MSG_A = 'Ciao da Alice';
const MSG_B = 'Ciao da Bob';

async function setupIdentity(page, alias) {
  await expect(page.locator('#screen-onboarding')).toBeVisible();
  await page.fill('#input-alias', alias);
  await page.click('button:has-text("Crea identità sicura")');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  await expect(page.locator('#home-alias')).toHaveText(alias);
}

async function hostInvite(page) {
  await page.click('#btn-host');
  await expect(page.locator('#screen-host')).toHaveClass(/active/);
  await expect(page.locator('#qr-host')).toBeVisible();
  // attendiamo che il QR sia generato e il testo popolato
  await expect(page.locator('#host-code-text')).toHaveValue(/^UC3I\./, { timeout: 10000 });
  const invite = await page.locator('#host-code-text').inputValue();
  // UN SOLO codice per direzione: niente frame multipli da inquadrare in sequenza
  expect(invite.length).toBeLessThan(900);
  expect(await page.locator('#qr-progress').count()).toBe(0);
  return invite;
}

async function joinAndAnswer(page, invite) {
  await page.click('#btn-join');
  await expect(page.locator('#screen-join')).toHaveClass(/active/);
  await page.click('#tab-paste');
  await page.fill('#input-invite', invite);
  await page.click('#btn-accept-invite');
  await page.waitForTimeout(3000);
  const joinStatus = await page.locator('#join-status').textContent();
  const hostStatus = await page.locator('#host-status').textContent();
  const toastText = await page.locator('#toast').isVisible() ? await page.locator('#toast').textContent() : '(nessun toast)';
  console.log('JOIN status:', joinStatus);
  console.log('HOST status:', hostStatus);
  console.log('TOAST:', toastText);
  // attendiamo che la risposta sia pronta e la schermata host-style compaia
  await expect(page.locator('#screen-host')).toHaveClass(/active/, { timeout: 15000 });
  await page.waitForFunction(() => document.querySelector('#host-code-text').value.startsWith('UC3A.'), { timeout: 15000 });
  const answer = await page.locator('#host-code-text').inputValue();
  console.log('JOIN answer:', answer.slice(0, 40), 'len', answer.length);
  return answer;
}

async function hostComplete(page, answer) {
  console.log('ANSWER length:', answer.length, 'prefix:', answer.slice(0, 20));
  await page.fill('#input-answer', answer);
  await page.click('#btn-complete-answer');
  await page.waitForTimeout(2000);
  const status = await page.locator('#host-status').textContent();
  console.log('HOST-STATUS after complete:', status);
  await expect(page.locator('#screen-chat')).toHaveClass(/active/, { timeout: 30000 });
}

test('flusso end-to-end: Alice ospita, Bob si unisce, scambiano messaggi', async ({ browser }, testInfo) => {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const alice = await context.newPage();
  const bob = await context.newPage();

  await alice.goto('/');
  await bob.goto('/');

  await setupIdentity(alice, ALIAS_A);
  await setupIdentity(bob, ALIAS_B);

  // Modalità manuale locale (STUN off → nessuna rete esterna, verifica copia/incolla UC3A)
  for (const page of [alice, bob]) {
    await page.click('#btn-settings');
    await page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
    await page.uncheck('#toggle-stun');
    await page.click('#screen-settings .btn-back');
  }

  const invite = await hostInvite(alice);
  const answer = await joinAndAnswer(bob, invite);
  await hostComplete(alice, answer);

  // Bob dovrebbe essere entrato in chat automaticamente quando il canale si apre
  await expect(bob.locator('#screen-chat')).toHaveClass(/active/, { timeout: 15000 });

  // Upgrade Post-Quantum in-band (ML-KEM-768 + ECDH P-256) automatico su entrambi i lati
  await expect(alice.locator('#chat-peer-status')).toContainText('PQ', { timeout: 15000 });
  await expect(bob.locator('#chat-peer-status')).toContainText('PQ', { timeout: 15000 });
  await expect(alice.locator('#chat-log')).toContainText('Protezione Post-Quantum attiva (ML-KEM-768 + ECDH P-256)', { timeout: 15000 });
  await expect(bob.locator('#chat-log')).toContainText('Protezione Post-Quantum attiva (ML-KEM-768 + ECDH P-256)', { timeout: 15000 });

  // Alice scrive
  await alice.fill('#input-message', MSG_A);
  await alice.click('.send-btn');
  await expect(bob.locator('.msg.in')).toContainText(MSG_A, { timeout: 10000 });

  // Bob risponde
  await bob.fill('#input-message', MSG_B);
  await bob.click('.send-btn');
  await expect(alice.locator('.msg.in')).toContainText(MSG_B, { timeout: 10000 });

  // Allegato in staging: resta nella barra anteprima finché non si preme Invia
  await alice.setInputFiles('#input-file', {
    name: 'segreto.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from('allegato-e2e'),
  });
  await expect(alice.locator('#pending-attach')).toBeVisible();
  await expect(alice.locator('#pending-attach-name')).toHaveText('segreto.txt');
  await expect(bob.locator('.msg-file-link')).toHaveCount(0);
  await alice.click('.send-btn');
  await expect(alice.locator('#pending-attach')).toBeHidden();
  await expect(bob.locator('.msg-file-link')).toContainText('Scarica', { timeout: 10000 });

  // Eliminazione E2E (tasto destro / pressione prolungata) su entrambi i dispositivi
  await alice.locator('.msg.out', { hasText: MSG_A }).click({ button: 'right' });
  await alice.click('#msg-sheet-delete');
  await expect(alice.locator('#uc-modal')).toBeVisible();
  await alice.click('#uc-modal-ok');
  await expect(alice.locator('.msg.out', { hasText: MSG_A })).toHaveCount(0);
  await expect(bob.locator('.msg.in', { hasText: MSG_A })).toHaveCount(0, { timeout: 10000 });

  await context.close();
});

test('primo contatto con UN solo codice: risposta cifrata automatica senza incollare UC3A', async ({ browser }) => {
  const RELAY_URL = 'https://localhost:8443/relay';
  const ctxA = await browser.newContext({ ignoreHTTPSErrors: true });
  const ctxB = await browser.newContext({ ignoreHTTPSErrors: true });
  const alice = await ctxA.newPage();
  const bob = await ctxB.newPage();

  for (const [page, alias] of [[alice, 'AliceAuto'], [bob, 'BobAuto']]) {
    await page.goto('/');
    await setupIdentity(page, alias);
    await page.click('#btn-settings');
    await page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
    await page.fill('#input-relay-url', RELAY_URL);
    await page.locator('#input-relay-url').dispatchEvent('change');
    await expect(page.locator('#relay-state')).toContainText('✓', { timeout: 15000 });
    await page.click('#screen-settings .btn-back');
  }

  const invite = await hostInvite(alice);
  await bob.click('#btn-join');
  await bob.click('#tab-paste');
  await bob.fill('#input-invite', invite);
  await bob.click('#btn-accept-invite');

  // Entrambi entrano in chat SENZA che Alice incolli nulla in #input-answer
  await expect(alice.locator('#screen-chat')).toHaveClass(/active/, { timeout: 25000 });
  await expect(bob.locator('#screen-chat')).toHaveClass(/active/, { timeout: 25000 });

  await bob.fill('#input-message', 'un-solo-codice-ok');
  await bob.click('.send-btn');
  await expect(alice.locator('.msg.in')).toContainText('un-solo-codice-ok', { timeout: 15000 });

  // Entrambi salvano il contatto DOPO lo scambio e chiudono: entrambi devono avere la cronologia
  for (const [page, peerAlias] of [[alice, 'BobAuto'], [bob, 'AliceAuto']]) {
    await page.click('#btn-chat-menu');
    await page.click('#menu-save-contact');
    await page.click('#btn-chat-back');
    await page.click('#btn-contacts');
    const rewind = page.locator('.contact-item .contact-history-btn');
    await expect(rewind).toHaveClass(/has-history/, { timeout: 10000 });
    await rewind.click();
    await expect(page.locator('#history-peer-name')).toHaveText(peerAlias);
    await expect(page.locator('#history-log')).toContainText('un-solo-codice-ok');
  }

  await ctxA.close();
  await ctxB.close();
});
