/**
 * Verifica d'integrazione: ogni import di ogni modulo ES dell'app deve
 * risolvere a un file esistente. Prevene reference rotti prima del deploy.
 */
import { readFileSync, existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

import { fileURLToPath } from 'node:url';

// relativo al file: il test deve girare anche in CI (Linux), non solo su questo PC
const ROOT = fileURLToPath(new URL('../public', import.meta.url));

const modules = [
  'js/main.js', 'js/crypto/util.js', 'js/crypto/identity.js',
  'js/crypto/session.js', 'js/crypto/ml-kem-768.js', 'js/crypto/schnorr-secp256k1.js',
  'js/store/db.js', 'js/store/history.js', 'js/store/vault.js', 'js/ui/i18n.js', 'js/ui/modal.js', 'js/ui/integrity.js',
  'js/net/channel.js', 'js/net/connect.js', 'js/net/rendezvous.js', 'js/net/envelope.js',
  'js/net/rendezvous-flow.js', 'js/net/wss-channel.js', 'js/net/invite.js', 'js/net/media.js',
  'js/scan.js', 'js/net/ring.js', 'js/net/push.js',
  'js/net/transport/index.js', 'js/net/transport/mqtt-ws.js',
  'js/net/transport/public-bus.js', 'js/net/transport/relay-transport.js',
  'js/net/transport/nostr-transport.js', 'js/net/transport/node-ws-transport.js',
  'js/vendor/qrcode.js', 'sw.js',
];

let errors = 0;
for (const mod of modules) {
  const src = readFileSync(join(ROOT, mod), 'utf8');
  const base = dirname(join(ROOT, mod));
  for (const m of src.matchAll(/import\s+[^'"]*['"]([^'"]+)['"]/g)) {
    const spec = m[1];
    const target = resolve(base, spec);
    if (!existsSync(target)) {
      console.error('  IMPORT ROTTO in', mod, '->', spec);
      errors++;
    }
  }
}

// riferimenti asset nell'HTML
const html = readFileSync(join(ROOT, 'index.html'), 'utf8');
for (const m of html.matchAll(/(?:src|href)="\.\/([^"]+)"/g)) {
  if (!existsSync(join(ROOT, m[1]))) {
    console.error('  ASSET MANCANTE in index.html ->', m[1]);
    errors++;
  }
}

console.log(errors === 0
  ? 'Integrazione OK: tutti gli import e gli asset risolvono.'
  : `${errors} problemi trovati.`);
process.exit(errors ? 1 : 0);
