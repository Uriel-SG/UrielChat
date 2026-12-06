// @ts-check
/**
 * Config per i test "live": usano i BROKER PUBBLICI reali (Internet).
 * Non fanno parte della suite automatica (`npm run test:e2e`), che deve
 * restare deterministica e offline.
 *
 * Uso:  npx playwright test --config=playwright.live.config.mjs --reporter=list
 */
import { defineConfig, devices } from '@playwright/test';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  testDir: join(__dirname, 'tests', 'live'),
  fullyParallel: false,
  workers: 1,
  reporter: 'list',
  timeout: 120000,
  use: {
    baseURL: 'https://localhost:8443',
    ignoreHTTPSErrors: true,
    screenshot: 'only-on-failure',
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'], permissions: ['camera'] },
    },
  ],
  webServer: {
    command: 'node server/server.mjs',
    url: 'https://localhost:8443',
    reuseExistingServer: true,
    ignoreHTTPSErrors: true,
  },
});