import { test, expect } from '@playwright/test';

test('i18n: default EN, switch live to IT and persist across reload', async ({ page }) => {
  await page.goto('/');
  await page.evaluate(async () => {
    if ('serviceWorker' in navigator) {
      for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister();
    }
    localStorage.removeItem('urielchat-lang-v1');
  });
  await page.reload({ force: true });

  // 1. Default = EN
  await expect(page.locator('html')).toHaveAttribute('lang', 'en');
  await expect(page.locator('#form-onboarding button[type="submit"]')).toHaveText('Create secure identity');
  await page.fill('#input-alias', 'Alice');
  await page.click('#form-onboarding button[type="submit"]');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  await expect(page.locator('#btn-host .action-title.only-classic')).toHaveText('Host a chat');
  await expect(page.locator('#home-identity')).toContainText('Fingerprint:');

  // 2. Switch to IT via Home toggle
  await page.click('#screen-home [data-lang-btn="it"]');
  await expect(page.locator('html')).toHaveAttribute('lang', 'it');
  await expect(page.locator('#btn-host .action-title.only-classic')).toHaveText('Ospita una chat');
  await expect(page.locator('#home-identity')).toContainText('Impronta:');

  // Persiste dopo reload
  await page.reload({ force: true });
  await expect(page.locator('html')).toHaveAttribute('lang', 'it');
  await expect(page.locator('#btn-host .action-title.only-classic')).toHaveText('Ospita una chat');

  // 3. Switch back to EN from Settings
  await page.click('#btn-settings');
  await page.click('#screen-settings [data-lang-btn="en"]');
  await expect(page.locator('html')).toHaveAttribute('lang', 'en');
  await expect(page.locator('#screen-settings .app-bar-title')).toHaveText('Settings');
});
