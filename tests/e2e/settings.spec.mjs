/**
 * E2E — Impostazioni: in vista le voci di tutti i giorni, il resto in "Avanzate".
 * Una scelta avanzata già fatta non deve restare nascosta.
 */
import { test, expect } from './fixtures.mjs';

test('impostazioni: essenziali in vista, avanzate chiuse ma aperte se personalizzate', async ({ page }) => {
  await page.fill('#input-alias', 'Mario');
  await page.click('button:has-text("Crea identità sicura")');
  await page.waitForSelector('#screen-home.active');
  await page.click('#btn-settings');
  for (const id of ['settings-fingerprint', 'select-home-view', 'btn-lock-setup', 'btn-backup-export', 'btn-wipe', 'btn-notify-permission', 'push-state']) {
    await expect(page.locator('#' + id)).toBeVisible();
  }
  const nascoste = ['toggle-stun', 'toggle-relay-only', 'toggle-tor-mode', 'input-ice-servers', 'select-transport', 'input-relay-url', 'input-push-url', 'settings-integrity'];
  for (const id of nascoste) await expect(page.locator('#' + id)).toBeHidden();

  await page.click('#settings-advanced > summary');
  for (const id of nascoste) await expect(page.locator('#' + id)).toBeVisible();
  await page.locator('#toggle-relay-only').check({ force: true });

  await page.click('#screen-settings .btn-back');
  await page.click('#btn-settings');
  await expect(page.locator('#toggle-relay-only')).toBeVisible();     // scelta fatta: resta in vista
  await page.locator('#toggle-relay-only').uncheck({ force: true });
  await page.click('#screen-settings .btn-back');
  await page.click('#btn-settings');
  await expect(page.locator('#toggle-relay-only')).toBeHidden();
});
