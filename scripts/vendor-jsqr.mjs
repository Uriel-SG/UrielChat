/**
 * UrielChat — vendoring di jsQR (decodificatore QR puro JS, Apache-2.0).
 *
 * PERCHÉ: BarcodeDetector esiste solo su Chromium; su iOS/Safari e Firefox la
 * fotocamera restava inutilizzabile. jsQR viene COPIATO in public/js/vendor e
 * servito dalla nostra origine: nessun CDN, nessuna richiesta terza, CSP
 * script-src 'self' intatta e funzionamento offline (PWA).
 *
 * Il bundle ufficiale è UMD: qui lo trasformiamo in modulo ES aggiungendo un
 * shim CommonJS in testa e l'export in coda (nessuna modifica al codice).
 *
 * Uso: npm install  &&  npm run vendor:qr
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SRC = join(ROOT, 'node_modules', 'jsqr', 'dist', 'jsQR.js');
const OUT_DIR = join(ROOT, 'public', 'js', 'vendor');
const OUT = join(OUT_DIR, 'jsqr.js');

const HEADER = `/**
 * jsQR 1.4.0 — decodificatore QR (Apache-2.0), vendored localmente.
 * Origine: node_modules/jsqr/dist/jsQR.js (bundle UMD, non modificato).
 * Rigenera con: npm run vendor:qr
 * Lo shim CommonJS in testa e l'export ES in coda sono le UNICHE aggiunte.
 */
const module = { exports: {} };
const exports = module.exports;
`;

if (!existsSync(SRC)) {
  console.error('jsQR non installato: esegui prima  npm install jsqr@1.4.0');
  process.exit(1);
}

const pkg = JSON.parse(readFileSync(join(ROOT, 'node_modules', 'jsqr', 'package.json'), 'utf8'));
const bundle = readFileSync(SRC, 'utf8');
if (bundle.includes('export default')) {
  console.error('bundle inatteso: contiene già un export ES');
  process.exit(1);
}

mkdirSync(OUT_DIR, { recursive: true });
writeFileSync(OUT, HEADER + bundle + '\nexport default module.exports;\n', 'utf8');
console.log(`jsQR ${pkg.version} (${pkg.license}) -> public/js/vendor/jsqr.js`);
console.log('dimensione:', (readFileSync(OUT).length / 1024).toFixed(0), 'KB');
