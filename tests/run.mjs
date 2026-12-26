/**
 * UrielChat — runner unico dei test non-browser.
 * Esegue in sequenza tutte le suite e i controlli statici, poi riassume.
 * Uso: npm test   (per gli E2E: npm run test:e2e)
 */
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));

const SUITES = [
  'crypto.test.mjs',        // critto: ECDSA/ECDH, HKDF, ratchet, AES-GCM
  'invite.test.mjs',        // codice UC2: SDP compatto, QR unico, validazione
  'envelope.test.mjs',      // busta ECIES del rendezvous (anti-replay)
  'mqtt.test.mjs',          // framing + client del bus pubblico
  'bus.test.mjs',           // trasporto bus pubblico (broker in-memory)
  'liveness.test.mjs',      // socket half-open: vitalità, riparazione, riconnessione
  'ring.test.mjs',          // squillo dei contatti salvati (trasporto finto)
  'answer-watch.test.mjs',  // la sveglia di chi risponde non è una chiamata
  'msg-ref.test.mjs',       // citazioni e modifiche dei messaggi
  'push.test.mjs',          // mini push server: VAPID ES256, anti-SSRF, autorizzazione
  'push-client.test.mjs',   // client push: token di coppia + integrazione col Worker
  'manifest.test.mjs',      // PWA: manifest, icone reali, CSP wss: in due punti
  'rendezvous.test.mjs',    // stanza deterministica + client relay
  'relay.test.mjs',         // worker relay (handshake only)
  'node-and-nostr.test.mjs',// Schnorr BIP-340, Nostr, RoomDO/WakeDO, alias UTF-8
  'pq-and-webauthn.test.mjs',// ML-KEM-768, SHA3/SHAKE, sessione PQ, WebAuthn PRF vault
  'wss-channel.test.mjs',   // Tor / no-WebRTC WSS-only E2E + RoomDO live broadcast
  'channel.test.mjs',       // "Solo relay TURN": mai un ripiego che esponga l'IP
  'integration.test.mjs',   // import e asset risolvono
  'check-imports.mjs',      // grafo degli import (nomi esportati davvero)
  'check-ids.mjs',          // ogni $('id') esiste in index.html
];

function runSuite(file) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [join(HERE, file)], { stdio: 'inherit' });
    child.on('error', (err) => { console.error('  spawn fallito:', err.message); resolve(1); });
    child.on('close', (code) => resolve(code ?? 1));
  });
}

const results = [];
for (const suite of SUITES) {
  console.log('\n=== ' + suite + ' ===');
  results.push({ suite, code: await runSuite(suite) });
}

const failed = results.filter((r) => r.code !== 0);
console.log('\n---------------- riepilogo ----------------');
for (const r of results) console.log((r.code === 0 ? '  ok   ' : '  FAIL ') + r.suite);
console.log(failed.length
  ? `\n${failed.length} suite fallite su ${results.length}.`
  : `\nTutte le ${results.length} suite passano.`);
process.exit(failed.length ? 1 : 0);
