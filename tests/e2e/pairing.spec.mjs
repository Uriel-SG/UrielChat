import { test, expect } from './fixtures.mjs';

/**
 * REGRESSIONE (bug reale segnalato): l'accoppiamento copia/incolla andava in
 * timeout. La PeerConnection in attesa resta viva ben oltre i 150 secondi, ma
 * un timer di 30 s chiudeva la sessione prima che il contatto riuscisse a
 * incollare la risposta. Qui si attende 35 s (oltre il vecchio limite) e poi si
 * completa l'accoppiamento: con il bug questo test falliva.
 */

async function setupIdentity(page, alias) {
  await expect(page.locator('#screen-onboarding')).toBeVisible();
  await page.fill('#input-alias', alias);
  await page.click('button:has-text("Crea identità sicura")');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
}

async function hostInvite(page) {
  await page.click('#btn-host');
  await expect(page.locator('#screen-host')).toHaveClass(/active/);
  await expect(page.locator('#host-code-text')).toHaveValue(/^UC3I\./, { timeout: 10000 });
  return page.locator('#host-code-text').inputValue();
}

test('accoppiamento lento: oltre 30 s di attesa non uccidono la sessione', async ({ browser }) => {
  test.setTimeout(180000);
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const alice = await context.newPage();
  const bob = await context.newPage();
  await alice.goto('/');
  await bob.goto('/');
  await setupIdentity(alice, 'Alice');
  await setupIdentity(bob, 'Bob');

  // Modalità manuale locale (STUN off → nessuna risposta automatica via bus)
  for (const page of [alice, bob]) {
    await page.click('#btn-settings');
    await page.evaluate(() => { document.getElementById('settings-advanced').open = true; });
    await page.uncheck('#toggle-stun');
    await page.click('#screen-settings .btn-back');
  }

  const invite = await hostInvite(alice);

  // chi ospita vede un conto alla rovescia invece di un'attesa muta
  await expect(alice.locator('#host-status'))
    .toHaveText(/Aspetto la risposta del contatto \(\d+:\d{2}\)/, { timeout: 10000 });

  // Bob incolla l'invito e produce la risposta
  await bob.click('#btn-join');
  await bob.click('#tab-paste');
  await bob.fill('#input-invite', invite);
  await bob.click('#btn-accept-invite');
  await expect(bob.locator('#host-code-text')).toHaveValue(/^UC3A\./, { timeout: 20000 });
  const answer = await bob.locator('#host-code-text').inputValue();

  // anche chi si collega vede il proprio conto alla rovescia
  await expect(bob.locator('#host-status'))
    .toHaveText(/Connessione P2P in corso — resta su questa schermata \(\d+:\d{2}\)/, { timeout: 10000 });

  // ATTESA UMANA: 35 s, oltre il vecchio limite di 30 s
  await bob.waitForTimeout(35000);
  await expect(bob.locator('#screen-host')).toHaveClass(/active/);
  await expect(bob.locator('#host-status')).toHaveText(/Connessione P2P in corso/);
  await expect(bob.locator('#toast')).toBeHidden();   // nessun errore tardivo

  // Alice incolla la risposta: la chat deve aprirsi su ENTRAMBI anche dopo l'attesa
  await alice.fill('#input-answer', answer);
  await alice.click('#btn-complete-answer');
  await expect(alice.locator('#screen-chat')).toHaveClass(/active/, { timeout: 30000 });
  await expect(bob.locator('#screen-chat')).toHaveClass(/active/, { timeout: 30000 });
});

test('abbandonando la schermata l attesa si chiude senza errori', async ({ page }) => {
  await setupIdentity(page, 'Solo');
  await hostInvite(page);
  await expect(page.locator('#host-status')).toHaveText(/Aspetto la risposta del contatto/);

  // si torna alla home: la sessione in attesa viene chiusa (niente zombie)
  await page.click('#screen-host .app-bar .icon-btn');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  await page.waitForTimeout(1200);
  await expect(page.locator('#toast')).toBeHidden();

  // e si può ricominciare subito: nuovo codice, nuovo conto alla rovescia
  const again = await hostInvite(page);
  expect(again).toMatch(/^UC3I\./);
  await expect(page.locator('#host-status')).toHaveText(/Aspetto la risposta del contatto/);
});
