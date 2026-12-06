import { test as base, expect } from '@playwright/test';

export const test = base.extend({
  browser: async ({ browser }, use) => {
    if (!browser.__ucLangPatched) {
      browser.__ucLangPatched = true;
      const origNewContext = browser.newContext.bind(browser);
      browser.newContext = async (...args) => {
        const ctx = await origNewContext(...args);
        await ctx.addInitScript(() => { window.__ucDefaultLang = 'it'; });
        return ctx;
      };
    }
    await use(browser);
  },
  context: async ({ context }, use) => {
    await context.addInitScript(() => { window.__ucDefaultLang = 'it'; });
    await use(context);
  },
  page: async ({ page }, use) => {
    await page.addInitScript(() => { window.__ucDefaultLang = 'it'; });
    await page.goto('/');
    // Nei test E2E non vogliamo cache del service worker tra un run e l'altro.
    await page.evaluate(async () => {
      if ('serviceWorker' in navigator) {
        const regs = await navigator.serviceWorker.getRegistrations();
        for (const r of regs) await r.unregister();
      }
    });
    await page.reload({ force: true });
    await use(page);
  },
});

export { expect };
