/**
 * UrielChat — genera le icone PNG dell'app dal logo del progetto.
 *
 * PERCHÉ SERVE: per installare la PWA, Chrome/Edge (desktop e Android) e iOS
 * vogliono icone PNG (192x192, 512x512, maskable, apple-touch 180). Gli SVG
 * non bastano. Qui si rasterizza `logo.webp` senza aggiungere dipendenze:
 * si usa Playwright (già devDependency) come browser headless + canvas.
 *
 * Uso: node scripts/make-icons.mjs
 */
import { chromium } from '@playwright/test';
import { readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ICONS = join(HERE, '..', 'public', 'icons');
const LOGO = join(ICONS, 'logo.webp');

/** sfondo = --bg del tema UrielSec; il logo resta al centro */
const BACKGROUND = '#05080f';

const TARGETS = [
  { file: 'icon-192.png', size: 192, ratio: 0.82 },
  { file: 'icon-512.png', size: 512, ratio: 0.82 },
  // maskable: il logo sta nella "safe zone" (~60%), così i ritagli non lo toccano
  { file: 'icon-maskable-512.png', size: 512, ratio: 0.58 },
  { file: 'apple-touch-icon-180.png', size: 180, ratio: 0.84 },
  { file: 'favicon.png', size: 128, ratio: 0.96, transparent: true },
];

const browser = await chromium.launch();
const page = await browser.newPage();

// Il logo viaggia come data URL: una pagina about:blank non può leggere
// file:// in Chromium headless, e un data URL non ha problemi di origine.
const logoDataUrl = 'data:image/webp;base64,'
  + (await readFile(LOGO)).toString('base64');

for (const { file, size, ratio, transparent = false } of TARGETS) {
  const dataUrl = await page.evaluate(async ({ url, size, ratio, background, transparent }) => {
    const img = new Image();
    img.src = url;
    await img.decode();

    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext('2d');
    if (!transparent) {
      ctx.fillStyle = background;
      ctx.fillRect(0, 0, size, size);
    }

    const side = size * ratio;
    const scale = Math.min(side / img.naturalWidth, side / img.naturalHeight);
    const w = img.naturalWidth * scale;
    const h = img.naturalHeight * scale;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(img, (size - w) / 2, (size - h) / 2, w, h);

    return canvas.toDataURL('image/png');
  }, { url: logoDataUrl, size, ratio, background: BACKGROUND, transparent });

  const bytes = Buffer.from(dataUrl.replace(/^data:image\/png;base64,/, ''), 'base64');
  await writeFile(join(ICONS, file), bytes);
  console.log(`${file.padEnd(26)} ${size}x${size}  ${bytes.length} byte`);
}

const dims = await page.evaluate(async (url) => {
  const img = new Image();
  img.src = url;
  await img.decode();
  return { w: img.naturalWidth, h: img.naturalHeight };
}, logoDataUrl);
console.log(`logo.webp: ${dims.w}x${dims.h}`);

await browser.close();
console.log('Icone PNG generate in public/icons/');

// promemoria: la lista di pre-cache dello SW va tenuta allineata
const sw = await readFile(join(HERE, '..', 'public', 'sw.js'), 'utf8');
const missing = TARGETS.map((t) => `./icons/${t.file}`).filter((p) => !sw.includes(p));
if (missing.length) {
  console.log('ATTENZIONE: aggiungi al pre-cache dello SW:', missing.join(', '));
}
