/**
 * Test per Schnorr BIP-340, NostrTransport, sanitizeAlias (H-5) e urielchat-node (RoomDO + WakeDO).
 */
import { strict as assert } from 'node:assert';
import { getPublicKey, signSchnorr, verifySchnorr } from '../public/js/crypto/schnorr-secp256k1.js';
import { NostrTransport } from '../public/js/net/transport/nostr-transport.js';
import { sanitizeAlias } from '../public/js/crypto/identity.js';
import { wakeContact, solvePow, registerCapability, revokeCapability } from '../public/js/net/push.js';
import nodeWorker, { RoomDO, WakeDO } from '../worker/src/node.mjs';
import { fromHex, toHex } from '../public/js/crypto/util.js';

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

await check('BIP-340 Schnorr: vettore ufficiale 0 + firma/verifica', async () => {
  // BIP-340 test vector 0
  const sk = fromHex('0000000000000000000000000000000000000000000000000000000000000003');
  const pk = getPublicKey(sk);
  assert.equal(toHex(pk).toUpperCase(), 'F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9');
  const msg = fromHex('0000000000000000000000000000000000000000000000000000000000000000');
  const aux = fromHex('0000000000000000000000000000000000000000000000000000000000000000');
  const sig = await signSchnorr(msg, sk, aux);
  assert.equal(
    toHex(sig).toUpperCase(),
    'E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0',
  );
  assert.equal(await verifySchnorr(sig, msg, pk), true);
  sig[0] ^= 1;
  assert.equal(await verifySchnorr(sig, msg, pk), false);
});

await check('sanitizeAlias: rimuove BiDi e blocca > 64 byte UTF-8 (H-5)', () => {
  assert.equal(sanitizeAlias('  Alice\u202e '), 'Alice');
  assert.throws(() => sanitizeAlias('€'.repeat(22)), /max 64 byte/); // 22 * 3 = 66 byte
  assert.equal(sanitizeAlias('€'.repeat(21)), '€'.repeat(21));        // 63 byte ok
});

await check('NostrTransport: scambio buste via relay in-memory', async () => {
  const subs = [];
  const makeSocket = () => {
    const ws = { readyState: 1, onopen: null, onmessage: null, onclose: null, onerror: null };
    ws.send = (raw) => {
      const msg = JSON.parse(raw);
      if (msg[0] === 'REQ') subs.push({ ws, subId: msg[1], filter: msg[2] });
      if (msg[0] === 'EVENT') {
        const ev = msg[1];
        for (const s of subs) {
          if (ev.tags.some((t) => t[0] === 'p' && s.filter['#p'].includes(t[1]))) {
            s.ws.onmessage?.({ data: JSON.stringify(['EVENT', s.subId, ev]) });
          }
        }
      }
    };
    ws.close = () => { ws.readyState = 3; };
    queueMicrotask(() => ws.onopen?.());
    return ws;
  };
  const a = new NostrTransport({ relays: ['wss://r1.test'], wsFactory: makeSocket });
  const b = new NostrTransport({ relays: ['wss://r1.test'], wsFactory: makeSocket });
  const got = [];
  const room = 'ab'.repeat(16);
  await b.subscribe(room, (m) => got.push(m));
  await a.publish(room, 'UCB2.payload-test');
  assert.deepEqual(got, ['UCB2.payload-test']);
  a.close(); b.close();
});

function memState() {
  const store = new Map();
  return {
    storage: {
      get: async (k) => store.get(k),
      put: async (k, v) => store.set(k, v),
      delete: async (k) => store.delete(k),
    },
    getWebSockets: () => [],
  };
}

await check('urielchat-node: RoomDO HTTP push/poll coerenti su storage DO', async () => {
  const roomDo = new RoomDO(memState());
  const wakeDo = new WakeDO(memState(), {});
  const env = {
    ROOMS: { idFromName: (id) => id, get: () => roomDo },
    WAKE: { idFromName: (id) => id, get: () => wakeDo },
  };
  const id = 'a'.repeat(32);
  await nodeWorker.fetch(new Request('https://n.test/room/' + id + '/push', {
    method: 'POST', body: JSON.stringify({ blob: 'UCB2.1' }),
  }), env);
  const poll = await nodeWorker.fetch(new Request('https://n.test/room/' + id + '/poll?after=-1'), env);
  assert.equal(poll.status, 200);
  assert.equal((await poll.json()).blob, 'UCB2.1');
});

await check('urielchat-node: WakeDO BYO-Wake asimmetrico con PoW e ADMIN_SECRET', async () => {
  const vapid = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const privJwk = await crypto.subtle.exportKey('jwk', vapid.privateKey);
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', vapid.publicKey));
  const env = {
    ADMIN_SECRET: 'secret-123',
    POW_BITS: '8',
    VAPID_PRIVATE_JWK: JSON.stringify(privJwk),
    VAPID_PUBLIC: Buffer.from(pubRaw).toString('base64url'),
    VAPID_SUBJECT: 'mailto:test@urielchat.org',
  };
  const wakeDo = new WakeDO(memState(), env);
  const roomDo = new RoomDO(memState());
  const nodeEnv = {
    ...env,
    ROOMS: { idFromName: (id) => id, get: () => roomDo },
    WAKE: { idFromName: (id) => id, get: () => wakeDo },
  };
  const token = 'cap_' + 'r'.repeat(32);
  const hash = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('urielchat-wake-v1:' + token))).toString('hex');

  const unauth = await nodeWorker.fetch(new Request('https://n.test/wake/register', {
    method: 'POST', body: JSON.stringify({ hash, subscription: { endpoint: 'https://fcm.googleapis.com/fcm/send/1' } }),
  }), nodeEnv);
  assert.equal(unauth.status, 401);

  const reg = await nodeWorker.fetch(new Request('https://n.test/wake/register', {
    method: 'POST',
    headers: { authorization: 'Bearer secret-123', 'content-type': 'application/json' },
    body: JSON.stringify({ hash, subscription: { endpoint: 'https://fcm.googleapis.com/fcm/send/1' } }),
  }), nodeEnv);
  assert.equal(reg.status, 200);

  let sent = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    if (String(url).startsWith('https://fcm.googleapis.com')) { sent++; return new Response('', { status: 201 }); }
    return nodeWorker.fetch(new Request(url, init), nodeEnv);
  };
  try {
    const res = await wakeContact({
      contact: { wake: { url: 'https://n.test', token, powBits: 8 } },
      fetchImpl: (u, i) => nodeWorker.fetch(new Request(u, i), nodeEnv),
    });
    assert.equal(res, 'ok');
    assert.equal(sent, 1);

    // senza PoW valido deve fallire
    const noPow = await nodeWorker.fetch(new Request('https://n.test/wake/ring', {
      method: 'POST', body: JSON.stringify({ token, pow: 'bad' }),
    }), nodeEnv);
    assert.equal(noPow.status, 403);
    assert.ok(await solvePow(token, 8));

    // client registerCapability -> wakeContact -> revokeCapability
    const cap = await registerCapability({
      url: 'https://n.test',
      adminSecret: 'secret-123',
      subscription: { endpoint: 'https://fcm.googleapis.com/fcm/send/cap2' },
      fetchImpl: (u, i) => nodeWorker.fetch(new Request(u, i), nodeEnv),
    });
    assert.equal(await wakeContact({
      contact: { wake: { url: cap.wakeUrl, token: cap.token, powBits: 8 } },
      fetchImpl: (u, i) => nodeWorker.fetch(new Request(u, i), nodeEnv),
    }), 'ok');
    assert.equal(await revokeCapability({
      url: 'https://n.test',
      adminSecret: 'secret-123',
      hash: cap.hash,
      fetchImpl: (u, i) => nodeWorker.fetch(new Request(u, i), nodeEnv),
    }), true);
    assert.equal(await wakeContact({
      contact: { wake: { url: cap.wakeUrl, token: cap.token, powBits: 8 } },
      fetchImpl: (u, i) => nodeWorker.fetch(new Request(u, i), nodeEnv),
    }), 'unavailable');
  } finally {
    globalThis.fetch = origFetch;
  }
});

console.log(`\n${passed} test passati, ${failed} falliti`);
if (failed) process.exit(1);
