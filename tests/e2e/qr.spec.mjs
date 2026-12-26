import { test, expect } from './fixtures.mjs';

test('host genera UN SOLO QR visibile e il codice testuale UC3I.', async ({ page }) => {
  await page.fill('#input-alias', 'HostTest');
  await page.click('button:has-text("Crea identità sicura")');
  await page.waitForSelector('#screen-home.active');
  await page.click('#btn-host');

  await expect(page.locator('#qr-host')).toBeVisible();
  await expect(page.locator('#host-code-text')).toBeHidden();   // il codice sta nel riquadro richiudibile
  await expect(page.locator('#host-status')).not.toHaveText(/Errore/);
  await expect(page.locator('#host-code-text')).toHaveValue(/^UC3I\./, { timeout: 10000 });

  // UN SOLO QR: nessun contatore di frame, codice entro la densità di un QR
  expect(await page.locator('#qr-progress').count()).toBe(0);
  const code = await page.locator('#host-code-text').inputValue();
  expect(code.length).toBeLessThan(900);
  expect(/^[ -~]+$/.test(code)).toBe(true);   // ASCII puro: i lettori non lo corrompono

  // Il QR deve essere visibile per intero nella viewport (o scrollabile fino a vederlo)
  const qrFullyVisible = await page.evaluate(() => {
    const el = document.querySelector('#qr-host');
    const parent = document.querySelector('.center-card');
    const beforeTop = el.getBoundingClientRect().top;
    if (beforeTop < 20) {
      parent.scrollTop = Math.max(0, parent.scrollTop - 50);
    }
    el.scrollIntoView({ block: 'center', inline: 'center' });
    const r = el.getBoundingClientRect();
    return r.top >= 0 && r.bottom <= window.innerHeight;
  });
  expect(qrFullyVisible).toBe(true);
});

test('codice non valido: errore VISIBILE sulla schermata attiva (mai un fallimento muto)', async ({ page }) => {
  await page.fill('#input-alias', 'JoinTest');
  await page.click('button:has-text("Crea identità sicura")');
  await page.waitForSelector('#screen-home.active');
  await page.click('#btn-join');
  await page.click('#tab-paste');

  await page.fill('#input-invite', 'UC1.vecchio-formato-non-piu-supportato');
  await page.click('#btn-accept-invite');

  // l'utente DEVE vedere perché non succede nulla
  await expect(page.locator('#join-status')).toContainText('✗', { timeout: 5000 });
  await expect(page.locator('#screen-join')).toHaveClass(/active/);
  await expect(page.locator('#toast')).toBeVisible();
});

// Verifica visibilità QR anche su viewport stretto (simula mobile)
test('QR visibile intero anche su viewport mobile', async ({ browser }) => {
  const page = await browser.newPage({
    viewport: { width: 390, height: 844 },
  });
  await page.goto('/');
  await page.fill('#input-alias', 'HostTest');
  await page.click('button:has-text("Crea identità sicura")');
  await page.waitForSelector('#screen-home.active');
  await page.click('#btn-host');
  await page.waitForSelector('#qr-host', { state: 'visible' });

  const ok = await page.evaluate(() => {
    const el = document.querySelector('#qr-host');
    if (!el) return { visible: false };
    el.scrollIntoView({ block: 'center', inline: 'center' });
    const r = el.getBoundingClientRect();
    return {
      visible: r.top >= 0 && r.bottom <= window.innerHeight && r.width > 0 && r.height > 0,
      top: Math.round(r.top), bottom: Math.round(r.bottom), h: window.innerHeight,
    };
  });
  expect(ok.visible).toBe(true);
  await page.close();
});

