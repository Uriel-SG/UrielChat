import { test, expect } from './fixtures.mjs';

/** Test isolato della logica Contatti usando localStorage mockato. */
test('salva, visualizza e rimuove un contatto in Contatti', async ({ page }) => {
  await page.goto('/');
  await page.fill('#input-alias', 'Host');
    await page.click('button:has-text("Crea")');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  const contact = { alias: 'Bob', fingerprint: 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef', pk: 'abc', savedAt: Date.now() };
  await page.evaluate((c) => { localStorage.setItem('urielchat-contacts-v1', JSON.stringify([c])); }, contact);
  await page.click('#btn-contacts');
  await expect(page.locator('#screen-contacts')).toHaveClass(/active/);
  await expect(page.locator('#contacts-empty')).toBeHidden();
  await expect(page.locator('.contact-item .name')).toHaveText('Bob');
  await expect(page.locator('.contact-item .fp')).toContainText('deadbeef');
  await page.click('.contact-item .contact-del-btn');
  await page.click('.uc-modal-card .btn-danger');
  await expect(page.locator('.contact-item')).toHaveCount(0);
  await expect(page.locator('#contacts-empty')).toBeVisible();
});
