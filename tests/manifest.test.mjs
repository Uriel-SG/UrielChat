/**
 * Test statici della PWA: manifest, icone, e le due policy CSP.
 *
 * Serve a prevenire regressioni silenziose: un'icona mancante o un CSP senza
 * `wss:` non si vedono nei test funzionali ma rompono installazione e bus.
 */
import { strict as assert } from 'node:assert';
import { readFileSync, existsSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const PUB = join(ROOT, 'public');

let passed = 0, failed = 0;
function check(name, fn) {
  try { fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

const manifest = JSON.parse(readFileSync(join(PUB, 'manifest.webmanifest'), 'utf8'));
const html = readFileSync(join(PUB, 'index.html'), 'utf8');
const sw = readFileSync(join(PUB, 'sw.js'), 'utf8');
const server = readFileSync(join(ROOT, 'server', 'server.mjs'), 'utf8');

/** larghezza/altezza reali da un IHDR PNG */
function pngSize(file) {
  const b = readFileSync(file);
  const magic = b.subarray(0, 8).toString('hex');
  assert.equal(magic, '89504e470d0a1a0a', file + ': non è un PNG');
  return { w: b.readUInt32BE(16), h: b.readUInt32BE(20) };
}

check('manifest: identità, avvio e modalità app', () => {
  assert.equal(manifest.name, 'UrielChat');
  assert.ok(manifest.short_name && manifest.short_name.length <= 12);
  assert.ok(manifest.start_url, 'start_url mancante');
  assert.ok(manifest.scope, 'scope mancante');
  assert.equal(manifest.display, 'standalone');
  assert.ok(manifest.display_override.includes('standalone'));
  assert.equal(manifest.background_color, '#05080f');
  assert.equal(manifest.theme_color, '#05080f');
});

check('manifest: icone 192 + 512 PNG + maskable (requisiti di installazione)', () => {
  const icone = manifest.icons || [];
  const trova = (size, purpose) => icone.find(
    (i) => i.sizes === size && (purpose ? i.purpose === purpose : true));
  const i192 = trova('192x192');
  const i512 = trova('512x512');
  const mask = icone.find((i) => i.purpose === 'maskable');
  assert.ok(i192, 'serve un\'icona 192x192');
  assert.ok(i512, 'serve un\'icona 512x512');
  assert.ok(mask, 'serve un\'icona maskable');
  for (const i of [i192, i512, mask]) assert.equal(i.type, 'image/png', i.src);
});

check('icone: i file esistono e le dimensioni dichiarate sono VERE', () => {
  for (const icon of manifest.icons) {
    if (icon.sizes === 'any') continue;
    const file = join(PUB, icon.src.replace(/^\.\//, ''));
    assert.ok(existsSync(file), 'file mancante: ' + icon.src);
    const [w, h] = icon.sizes.split('x').map(Number);
    const real = pngSize(file);
    assert.equal(real.w, w, icon.src + ': larghezza reale ' + real.w);
    assert.equal(real.h, h, icon.src + ': altezza reale ' + real.h);
  }
});

check('index.html: manifest, apple-touch-icon PNG, theme-color', () => {
  assert.match(html, /rel="manifest"/);
  assert.match(html, /rel="apple-touch-icon"[^>]*\.png/);
  assert.match(html, /name="theme-color"/);
  const m = html.match(/apple-touch-icon[^>]*href="\.\/([^"]+)"/);
  assert.ok(m, 'apple-touch-icon non trovato');
  const file = join(PUB, m[1]);
  assert.ok(existsSync(file), 'apple-touch-icon mancante: ' + m[1]);
  const real = pngSize(file);
  assert.equal(real.w, 180, 'apple-touch-icon dovrebbe essere 180x180');
});

check('service worker: icone nel pre-cache e cache bumpata', () => {
  for (const icon of manifest.icons) {
    if (icon.type === 'image/svg+xml') continue;
    assert.ok(sw.includes(icon.src), 'pre-cache senza ' + icon.src);
  }
  assert.match(sw, /const CACHE = 'urielchat-v\d+'/);
  assert.ok(sw.includes('./js/net/ring.js'), 'ring.js non è nel pre-cache');
});

check('CSP: wss: presente sia nel meta sia nell\'header del server (regressione)', () => {
  // bug reale: con wss: solo nel meta la WebSocket veniva comunque bloccata
  assert.match(html, /connect-src[^"]*wss:/, 'meta CSP senza wss:');
  assert.match(server, /connect-src[^"]*wss:/, 'header CSP del server senza wss:');
});

check('manifest: id relativo allo scope (funziona anche in sottocartella)', () => {
  // con id "/" un hosting tipo GitHub Pages (/nome-repo/) diventa non installabile
  assert.equal(manifest.id, './');
  assert.equal(manifest.scope, './');
});

check('manifest: start_url senza redirect (Cloudflare risponde 308 a /index.html)', () => {
  assert.equal(manifest.start_url, './');
});

check('CSP: header di produzione coerente col meta (regressione intersezione)', () => {
  const meta = html.match(/http-equiv="Content-Security-Policy"\s*\n?\s*content="([^"]+)"/);
  assert.ok(meta, 'CSP meta non trovata');
  const headers = readFileSync(join(PUB, '_headers'), 'utf8');
  const riga = headers.match(/Content-Security-Policy:\s*(.+)/);
  assert.ok(riga, 'CSP non trovata in public/_headers');
  // l'header deve CONTENERE la policy del meta: così non può bloccare nulla
  assert.ok(riga[1].includes(meta[1]),
    'la CSP dell\'header differisce da quella del meta:\n meta:   ' + meta[1]
    + '\n header: ' + riga[1]);
  assert.match(riga[1], /wss:/, 'header CSP senza wss:');
  assert.match(riga[1], /frame-ancestors 'none'/, 'header senza frame-ancestors');
});

check('repository: nessun certificato/segreto pubblicato', () => {
  const ignore = readFileSync(join(ROOT, '.gitignore'), 'utf8');
  assert.match(ignore, /certs\//, '.gitignore non esclude certs/ (chiave privata TLS)');
  assert.match(ignore, /node_modules\//);
});

console.log(`\n${passed} test passati, ${failed} falliti`);
process.exit(failed ? 1 : 0);