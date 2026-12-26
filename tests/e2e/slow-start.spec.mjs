import { test, expect } from '@playwright/test';

/**
 * E2E: l'avvio non deve dipendere dalla rete. Con sw.js lento a rispondere
 * la registrazione del service worker resta in sospeso per secondi: nel
 * frattempo l'app deve già sapere se esiste un profilo, e quando la
 * registrazione finisce non deve spostare l'utente da dove si trova.
 */

const SW_DELAY = 4000;

async function newContext(browser) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  // il wizard è saltato quando navigator.webdriver è true: qui serve quello vero
  await context.addInitScript(() => {
    Object.defineProperty(Navigator.prototype, 'webdriver', { get: () => false });
    const real = ServiceWorkerContainer.prototype.register;
    window.__swDone = false;
    ServiceWorkerContainer.prototype.register = async function register(...args) {
      await new Promise((r) => setTimeout(r, window.__swDelay ?? 0));
      try { return await real.apply(this, args); } finally { setTimeout(() => { window.__swDone = true; }, 500); }
    };
  });
  await context.addInitScript((ms) => { window.__swDelay = ms; }, SW_DELAY);
  return context;
}

const swDone = (page) => page.waitForFunction(() => window.__swDone, null, { timeout: SW_DELAY + 10000 });

async function createProfile(page, alias) {
  await page.goto('/');
  await page.fill('#input-alias', alias);
  await page.click('#form-onboarding button[type="submit"]');
  await expect(page.locator('#screen-welcome')).toHaveClass(/active/);
}

test('primo avvio con rete lenta: la guida iniziale non sparisce', async ({ browser }) => {
  const context = await newContext(browser);
  const page = await context.newPage();
  await createProfile(page, 'Mario');
  await page.click('#btn-wiz-tour-next');
  await swDone(page);
  await expect(page.locator('#screen-welcome')).toHaveClass(/active/);
  await expect(page.locator('#wiz-step-pin')).toBeVisible();
  await context.close();
});

test('rete lenta: "Ospita" premuto subito non riporta alla Home', async ({ browser }) => {
  const context = await newContext(browser);
  const page = await context.newPage();
  await createProfile(page, 'Mario');
  await page.click('#btn-wiz-skip-all');
  await page.click('#btn-host');
  await expect(page.locator('#screen-host')).toHaveClass(/active/);
  await swDone(page);
  await expect(page.locator('#screen-host')).toHaveClass(/active/);
  await context.close();
});

test('rete lenta: chi ha già un profilo lo ritrova subito e non può sovrascriverlo', async ({ browser }) => {
  const context = await newContext(browser);
  const page = await context.newPage();
  await createProfile(page, 'Mario');
  await page.click('#btn-wiz-skip-all');
  const fp = await page.textContent('#home-identity');

  await page.reload();
  await expect(page.locator('#screen-home')).toHaveClass(/active/, { timeout: SW_DELAY - 1500 });

  // caso limite: nome inviato nell'istante stesso in cui la pagina è pronta
  await page.reload({ waitUntil: 'commit' });
  await page.waitForFunction(() => document.readyState === 'complete');
  await page.evaluate(() => {
    document.getElementById('input-alias').value = 'Altro';
    document.getElementById('form-onboarding').requestSubmit();
  });
  await swDone(page);
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  await expect(page.locator('#home-alias')).toHaveText('Mario');
  expect(await page.textContent('#home-identity')).toBe(fp);
  await context.close();
});

test('rete lenta: con il PIN attivo compare subito il blocco', async ({ browser }) => {
  const context = await newContext(browser);
  const page = await context.newPage();
  await createProfile(page, 'Mario');
  await page.click('#btn-wiz-tour-next');
  await page.fill('#input-wiz-pin', '4821');
  await page.fill('#input-wiz-pin2', '4821');
  await page.click('#btn-wiz-pin-save');
  await expect(page.locator('#wiz-step-bio')).toBeVisible();
  await page.reload();
  await expect(page.locator('#screen-lock')).toHaveClass(/active/, { timeout: SW_DELAY - 1500 });
  await swDone(page);
  await expect(page.locator('#screen-lock')).toHaveClass(/active/);
  await context.close();
});
