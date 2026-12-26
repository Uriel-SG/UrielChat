/**
 * Test del client rendezvous (public/js/net/rendezvous.js) in Node.
 * Il modulo è puro (fetch + WebCrypto) quindi eseguibile senza browser.
 * Il relay viene esercitato STUBBANDO fetch sul modulo del Worker: prova
 * l'integrazione client/relay senza aprire socket.
 */
import { strict as assert } from 'node:assert';
import { deriveRoomId, isHostRole, RendezvousClient } from '../public/js/net/rendezvous.js';
import { createCodePicker } from '../public/js/net/rendezvous-flow.js';

const worker = (await import('../worker/src/relay.mjs')).default;

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

const FP_A = 'a1'.repeat(32);
const FP_B = 'b2'.repeat(32);

await check('deriveRoomId: deterministico', async () => {
  const x = await deriveRoomId(FP_A, FP_B);
  const y = await deriveRoomId(FP_A, FP_B);
  assert.equal(x, y);
});

await check('deriveRoomId: indipendente dall\'ordine (A,B == B,A)', async () => {
  assert.equal(await deriveRoomId(FP_A, FP_B), await deriveRoomId(FP_B, FP_A));
});

await check('deriveRoomId: formato 32 cifre esadecimali (atteso dal worker)', async () => {
  assert.match(await deriveRoomId(FP_A, FP_B), /^[a-f0-9]{32}$/);
});

await check('deriveRoomId: coppie diverse -> stanze diverse', async () => {
  const fpC = 'c3'.repeat(32);
  assert.notEqual(await deriveRoomId(FP_A, FP_B), await deriveRoomId(FP_A, fpC));
});

await check('deriveRoomId: rifiuta impronte malformate', async () => {
  await assert.rejects(() => deriveRoomId('non-hex!', FP_B), /impronta non valida/);
  await assert.rejects(() => deriveRoomId('', FP_B), /impronta non valida/);
});

await check('deriveRoomId: rifiuta impronte identiche (stesso dispositivo)', async () => {
  await assert.rejects(() => deriveRoomId(FP_A, FP_A), /identiche/);
});

await check('richiamata: l\'invito della chiamata precedente viene scartato, in qualunque ordine arrivi', async () => {
  const old = ['UC3I.vecchio', 1010], cur = ['UC3I.nuovo', 5020];
  let p = createCodePicker();                       // consegna in ordine: squillo1 invito1 squillo2 invito2
  p.ring(1000); assert.equal(p.offer(...old), true);
  assert.equal(p.ring(5000), true); assert.equal(p.best, null);
  assert.equal(p.offer(...old), false);
  p.offer(...cur); assert.equal(p.best.code, cur[0]);
  p = createCodePicker();                           // invito vecchio dopo lo squillo nuovo
  p.ring(5000); assert.equal(p.offer(...old), false);
  p.offer(...cur); assert.equal(p.best.code, cur[0]);
  assert.equal(p.ring(1000), false);                // uno squillo vecchio non cambia nulla
  assert.equal(p.best.code, cur[0]);
});

await check('codice già usato o risposta troppo vecchia: scartati; senza squilli vince il più recente', async () => {
  const p = createCodePicker({ used: new Set(['UC3I.usato']) });
  assert.equal(p.offer('UC3I.usato', 9000), false);
  p.offer('UC3I.b', 20); p.offer('UC3I.a', 10);
  assert.equal(p.best.code, 'UC3I.b');
  const h = createCodePicker({ minTs: 1000 });
  assert.equal(h.offer('UC3A.x', 999), false);
  assert.equal(h.offer('UC3A.x', 1000), true);
});

await check('isHostRole: asimmetrico e coerente tra i due lati', async () => {
  assert.equal(isHostRole(FP_A, FP_B), true);
  assert.equal(isHostRole(FP_B, FP_A), false);
});

await check('RendezvousClient: rifiuta URL non HTTPS (downgrade)', async () => {
  assert.throws(() => new RendezvousClient('http://relay.test'), /https/);
  assert.throws(() => new RendezvousClient(''), /https/);
});

await check('RendezvousClient: ensureRoom valida l\'id prima di qualsiasi richiesta', async () => {
  const client = new RendezvousClient('https://relay.test');
  await assert.rejects(() => client.ensureRoom('../etc/passwd'), /id stanza non valido/);
});

/* ---- integrazione client <-> worker (fetch stubbato) ---- */

const realFetch = globalThis.fetch;
globalThis.fetch = (url, init) => worker.fetch(new Request(String(url), init));

try {
  await check('client+worker: ensureRoom crea la stanza deterministica', async () => {
    const client = new RendezvousClient('https://relay.local');
    const roomId = await deriveRoomId(FP_A, FP_B);
    assert.equal(await client.ensureRoom(roomId), roomId);
    // idempotente
    assert.equal(await client.ensureRoom(roomId), roomId);
  });

  await check('client+worker: push + pollAfter consegna il blob una sola volta', async () => {
    const client = new RendezvousClient('https://relay.local');
    const roomId = await deriveRoomId(FP_A, 'd4'.repeat(32));
    await client.ensureRoom(roomId);
    await client.push(roomId, 'H.123.invito');
    const first = await client.pollAfter(roomId, -1);
    assert.equal(first.blob, 'H.123.invito');
    assert.equal(first.index, 0);
    const second = await client.pollAfter(roomId, first.index);
    assert.equal(second, null, 'nessuna riconsegna dello stesso blob');
  });

  await check('client+worker: waitForBlob riceve il blob dell\'altra parte', async () => {
    const alice = new RendezvousClient('https://relay.local');
    const bob = new RendezvousClient('https://relay.local/');   // slash finale tollerato
    const roomId = await deriveRoomId(FP_A, 'e5'.repeat(32));
    await alice.ensureRoom(roomId);
    const pending = bob.waitForBlob(roomId, (b) => b.startsWith('H.'), { timeoutMs: 8000 });
    await new Promise((r) => setTimeout(r, 50));
    await alice.push(roomId, 'H.999.offerta');
    assert.equal(await pending, 'H.999.offerta');
  });

  await check('client+worker: waitForBlob scarta i blob che non soddisfano il filtro', async () => {
    const client = new RendezvousClient('https://relay.local');
    const roomId = await deriveRoomId(FP_A, 'f6'.repeat(32));
    await client.ensureRoom(roomId);
    await client.push(roomId, 'A.1.risposta-vecchia');
    await assert.rejects(
      () => client.waitForBlob(roomId, (b) => b.startsWith('H.'), { timeoutMs: 1500 }),
      /timeout/);
  });

  await check('client+worker: push rifiuta blob oversize lato client', async () => {
    const client = new RendezvousClient('https://relay.local');
    await assert.rejects(() => client.push('a'.repeat(32), 'x'.repeat(70 * 1024)), /troppo grande/);
  });
} finally {
  globalThis.fetch = realFetch;
}

console.log(`\n${passed} test passati, ${failed} falliti`);
process.exit(failed ? 1 : 0);
