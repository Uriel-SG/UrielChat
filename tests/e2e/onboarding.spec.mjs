import { test, expect } from './fixtures.mjs';

test('onboarding crea identità e mostra alias in home', async ({ page }) => {
  await expect(page.locator('#screen-onboarding')).toBeVisible();
  await page.fill('#input-alias', 'Alice');
  await page.click('button:has-text("Crea identità sicura")');

  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  await expect(page.locator('#home-alias')).toHaveText('Alice');
  await expect(page.locator('#home-identity')).toContainText('Impronta:');
});

test('alias è visibile anche in impostazioni', async ({ page }) => {
  await page.fill('#input-alias', 'Bob');
  await page.click('button:has-text("Crea identità sicura")');
  await page.click('#btn-settings');
  await expect(page.locator('#settings-alias')).toHaveText('Bob');
});

test('home usa il logo di progetto (logo.webp) anziché l’icona simboletto', async ({ page }) => {
  await page.fill('#input-alias', 'Bob');
  await page.click('button:has-text("Crea identità sicura")');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  const src = await page.locator('.app-bar-logo').getAttribute('src');
  const big = await page.locator('.logo-big').getAttribute('src');
  expect(src && src.endsWith('logo.webp')).toBe(true);
  expect(big && big.endsWith('logo.webp')).toBe(true);
});
