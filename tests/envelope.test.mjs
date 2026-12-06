/**
 * Test della busta di rendezvous (public/js/net/envelope.js).
 *
 * Verifica le proprietà che rendono accettabile usare un trasporto PUBBLICO:
 *  - solo il destinatario apre la busta;
 *  - il ciphertext non contiene il codice in chiaro;
 *  - manomissione, replay, stanza sbagliata e scadenza vengono rifiutate.
 */
import { strict as assert } from 'node:assert';
import { sealEnvelope, openEnvelope, ENVELOPE_PREFIX } from '../public/js/net/envelope.js';
import { toHex, sha256 } from '../public/js/crypto/util.js';

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

/** identità minima per l'envelope: servono solo le chiavi ECDH + impronta */
async function makeIdentity(alias) {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  return {
    alias,
    ecdhPubRaw: pubRaw,
    ecdhPubHex: toHex(pubRaw),
    ecdhPriv: pair.privateKey,
    fingerprint: toHex(await sha256(pubRaw)),
  };
}

const ROOM = 'a'.repeat(32);
const CODE = 'UC3I.esempio-di-codice-di-handshake-lungo-abbastanza';

const alice = await makeIdentity('Alice');
const bob = await makeIdentity('Bob');
const carol = await makeIdentity('Carol');

await check('round-trip: Bob apre la busta sigillata da Alice', async () => {
  const env = await sealEnvelope(bob.ecdhPubHex, ROOM, CODE);
  assert.ok(env.startsWith(ENVELOPE_PREFIX), 'prefisso atteso');
  const { code, ts, id } = await openEnvelope(bob, ROOM, env);
  assert.equal(code, CODE);
  assert.ok(Math.abs(Date.now() - ts) < 5000, 'ts plausibile');
  assert.match(id, /^[0-9a-f]{32}$/);
});

await check('confidenzialità: il codice non è nel ciphertext', async () => {
  const env = await sealEnvelope(bob.ecdhPubHex, ROOM, CODE);
  assert.ok(!env.includes(CODE), 'codice in chiaro trovato nella busta');
  assert.ok(!env.toLowerCase().includes('uc3i'), 'prefisso del codice in chiaro');
});

await check('destinatario sbagliato: Carol non apre la busta per Bob', async () => {
  const env = await sealEnvelope(bob.ecdhPubHex, ROOM, CODE);
  await assert.rejects(() => openEnvelope(carol, ROOM, env), /illeggibile/);
});

await check('stanza sbagliata: l\'AD lega la busta alla sua stanza', async () => {
  const env = await sealEnvelope(bob.ecdhPubHex, ROOM, CODE);
  await assert.rejects(() => openEnvelope(bob, 'b'.repeat(32), env), /illeggibile/);
});

await check('manomissione del ciphertext: rifiutata dal tag GCM', async () => {
  const env = await sealEnvelope(bob.ecdhPubHex, ROOM, CODE);
  const body = env.slice(ENVELOPE_PREFIX.length);
  const tampered = body.slice(0, -3) + (body.at(-3) === 'A' ? 'B' : 'A') + body.slice(-2);
  await assert.rejects(() => openEnvelope(bob, ROOM, ENVELOPE_PREFIX + tampered));
});

await check('replay: la seconda apertura della stessa busta è rifiutata', async () => {
  const seen = new Set();
  const env = await sealEnvelope(bob.ecdhPubHex, ROOM, CODE);
  await openEnvelope(bob, ROOM, env, { seen });
  await assert.rejects(() => openEnvelope(bob, ROOM, env, { seen }), /replay/);
});

await check('due buste diverse hanno id diversi (nessuna collisione banale)', async () => {
  const a = await openEnvelope(bob, ROOM, await sealEnvelope(bob.ecdhPubHex, ROOM, CODE));
  const b = await openEnvelope(bob, ROOM, await sealEnvelope(bob.ecdhPubHex, ROOM, CODE));
  assert.notEqual(a.id, b.id);
});

await check('scadenza: una busta vecchia viene rifiutata', async () => {
  const env = await sealEnvelope(bob.ecdhPubHex, ROOM, CODE);
  const later = Date.now() + 6 * 60 * 1000;
  await assert.rejects(() => openEnvelope(bob, ROOM, env, { now: later }), /scaduta/);
});

await check('input ostili: prefisso assente, base64 rotto, troncato', async () => {
  await assert.rejects(() => openEnvelope(bob, ROOM, 'NOPE.abc'), /non riconosciuta/);
  await assert.rejects(() => openEnvelope(bob, ROOM, ENVELOPE_PREFIX + '!!!'), /base64url/);
  await assert.rejects(() => openEnvelope(bob, ROOM, ENVELOPE_PREFIX + 'AAAA'), /troppo corta/);
});

await check('anti-abuso: busta oversize rifiutata prima di decodificare', async () => {
  const huge = ENVELOPE_PREFIX + 'A'.repeat(20000);
  await assert.rejects(() => openEnvelope(bob, ROOM, huge), /troppo grande/);
});

await check('rifiuta codice vuoto o oversize in sigillatura', async () => {
  await assert.rejects(() => sealEnvelope(bob.ecdhPubHex, ROOM, ''), /non valido/);
  await assert.rejects(() => sealEnvelope(bob.ecdhPubHex, ROOM, 'x'.repeat(5000)), /non valido/);
});

await check('andata e ritorno simmetrico: Alice e Bob si aprono a vicenda', async () => {
  const toBob = await sealEnvelope(bob.ecdhPubHex, ROOM, 'offerta-di-Alice', alice);
  const toAlice = await sealEnvelope(alice.ecdhPubHex, ROOM, 'risposta-di-Bob', bob);
  assert.equal((await openEnvelope(bob, ROOM, toBob, { expectedPeerEcdhPubHex: alice.ecdhPubHex })).code, 'offerta-di-Alice');
  assert.equal((await openEnvelope(alice, ROOM, toAlice, { expectedPeerEcdhPubHex: bob.ecdhPubHex })).code, 'risposta-di-Bob');
});

await check('modo autenticato: rifiuta buste anonime o di terzi (anti-eviction seen)', async () => {
  const seen = new Set();
  const anon = await sealEnvelope(bob.ecdhPubHex, ROOM, CODE);
  await assert.rejects(() => openEnvelope(bob, ROOM, anon, { seen, expectedPeerEcdhPubHex: alice.ecdhPubHex }), /non autenticata/);
  const fromCarol = await sealEnvelope(bob.ecdhPubHex, ROOM, CODE, carol);
  await assert.rejects(() => openEnvelope(bob, ROOM, fromCarol, { seen, expectedPeerEcdhPubHex: alice.ecdhPubHex }), /illeggibile/);
  assert.equal(seen.size, 0, 'buste non autenticate non toccano seen');
});

await check('rifiuta timestamp troppo nel futuro (> 60s)', async () => {
  const env = await sealEnvelope(bob.ecdhPubHex, ROOM, CODE, alice);
  await assert.rejects(
    () => openEnvelope(bob, ROOM, env, { now: Date.now() - 120 * 1000, expectedPeerEcdhPubHex: alice.ecdhPubHex }),
    /scaduta/);
});

console.log(`\n${passed} test passati, ${failed} falliti`);
process.exit(failed ? 1 : 0);
