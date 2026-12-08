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

test('ricerca nei contatti e ordinamento in 3 modalità (recent, frequent, alpha)', async ({ page }) => {
  await page.goto('/');
  await page.fill('#input-alias', 'Host');
  await page.click('button:has-text("Crea")');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);

  const now = Date.now();
  const list = [
    { alias: 'Zoe', fingerprint: '11'.repeat(32), pk: '04' + '11'.repeat(64), savedAt: now - 3000, useCount: 1 },
    { alias: 'Alice', fingerprint: '22'.repeat(32), pk: '04' + '22'.repeat(64), savedAt: now - 2000, useCount: 9 },
    { alias: 'Mario', fingerprint: '33'.repeat(32), pk: '04' + '33'.repeat(64), savedAt: now - 1000, useCount: 4 },
  ];
  await page.evaluate((c) => { localStorage.setItem('urielchat-contacts-v1', JSON.stringify(c)); }, list);
  await page.click('#btn-contacts');
  await expect(page.locator('#contacts-toolbar')).toBeVisible();

  // Default: data di accoppiamento (più recente in cima: Mario, Alice, Zoe)
  await expect(page.locator('.contact-item .name')).toHaveText(['Mario', 'Alice', 'Zoe']);

  // Più frequenti (Alice=9, Mario=4, Zoe=1)
  await page.selectOption('#select-contacts-sort', 'frequent');
  await expect(page.locator('.contact-item .name')).toHaveText(['Alice', 'Mario', 'Zoe']);

  // Ordine alfabetico (Alice, Mario, Zoe)
  await page.selectOption('#select-contacts-sort', 'alpha');
  await expect(page.locator('.contact-item .name')).toHaveText(['Alice', 'Mario', 'Zoe']);

  // Ricerca per nome + stato vuoto + svuota ricerca
  await page.fill('#input-contacts-search', 'zoe');
  await expect(page.locator('.contact-item .name')).toHaveText(['Zoe']);
  await page.fill('#input-contacts-search', 'nessuno');
  await expect(page.locator('.contact-item')).toHaveCount(0);
  await expect(page.locator('#contacts-no-match')).toBeVisible();
  await page.click('#btn-contacts-search-clear');
  await expect(page.locator('#contacts-no-match')).toBeHidden();
  await expect(page.locator('.contact-item')).toHaveCount(3);
});
