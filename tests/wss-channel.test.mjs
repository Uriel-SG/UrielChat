/**
 * Test unità per modalità compatibile Tor (solo WSS, zero WebRTC):
 *  - SDP sintetico firmato UC3 (`makeWssOnlySdp`, `isWssOnlySdp`, manomissione firma)
 *  - Auto-detection su joinConnection con WebRTC presente ma offerta WSS-only
 *  - Handshake E2E completo hostConnection + joinConnection su WssChannel + Double Ratchet
 *  - Joiner che arriva PRIMA dell'host + buffering messaggi prima di addEventListener
 *  - RoomDO modalita `live: true` (zero persistenza su blobs/SQLite, no echo al mittente)
 */
import { strict as assert } from 'node:assert';

const { concat, toHex, sha256 } = await import('../public/js/crypto/util.js');
const { encryptMessage, decryptMessage, destroySession } = await import('../public/js/crypto/session.js');
const {
  makeWssOnlySdp, isWssOnlySdp, encodePayload, decodePayload, verifyInviteSignature,
} = await import('../public/js/net/invite.js');
const { WssChannel, deriveWssChatRoomId } = await import('../public/js/net/wss-channel.js');
const { hostConnection, joinConnection } = await import('../public/js/net/connect.js');
const { default: nodeWorker, RoomDO } = await import('../worker/src/node.mjs');

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.stack || e.message); }
}

async function makeTestIdentity(alias) {
  const ecdsaPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const ecdhPair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const ecdsaPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', ecdsaPair.publicKey));
  const ecdhPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', ecdhPair.publicKey));
  const fingerprint = toHex(await sha256(concat(ecdsaPubRaw, ecdhPubRaw)));
  return {
    alias,
    fingerprint,
    ecdsaPubRaw,
    ecdhPubRaw,
    ecdsaPriv: ecdsaPair.privateKey,
    ecdhPriv: ecdhPair.privateKey,
  };
}

function createMemoryHub() {
  const rooms = new Map(); // roomId -> Set<cb>
  return {
    makeTransport() {
      const subs = new Map();
      let closed = false;
      return {
        republishMs: 0,
        async ready() {
          if (closed) throw new Error('trasporto chiuso');
          return 1;
        },
        async publish(roomId, payload) {
          if (closed) throw new Error('trasporto chiuso');
          const set = rooms.get(roomId);
          if (!set) return;
          for (const fn of [...set]) {
            queueMicrotask(() => { try { fn(String(payload)); } catch {} });
          }
        },
        async subscribe(roomId, cb) {
          if (closed) throw new Error('trasporto chiuso');
          if (!rooms.has(roomId)) rooms.set(roomId, new Set());
          rooms.get(roomId).add(cb);
          subs.set(cb, roomId);
          return () => {
            rooms.get(roomId)?.delete(cb);
            subs.delete(cb);
          };
        },
        close() {
          closed = true;
          for (const [cb, roomId] of subs) rooms.get(roomId)?.delete(cb);
          subs.clear();
        },
      };
    },
  };
}

await check('invite WSS-only: roundtrip makeWssOnlySdp -> UC3 -> decodePayload + anti-tamper', async () => {
  const alice = await makeTestIdentity('Alice');
  const nonceHex = toHex(crypto.getRandomValues(new Uint8Array(32)));
  const eph = toHex(crypto.getRandomValues(new Uint8Array(32)));
  assert.ok(eph.length === 64);

  const sdp = makeWssOnlySdp(nonceHex, 'offer');
  assert.equal(isWssOnlySdp(sdp), true);

  const ephPair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const ephPub = new Uint8Array(await crypto.subtle.exportKey('raw', ephPair.publicKey));
  const code = await encodePayload('I', {
    ecdhPub: alice.ecdhPubRaw,
    ephPub,
    pk: alice.ecdsaPubRaw,
    dtlsFpHex: nonceHex,
    alias: alice.alias,
    sdp,
    signFn: async (d) => new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, alice.ecdsaPriv, d)),
  });

  const dec = await decodePayload(code);
  assert.equal(dec.wssOnly, true);
  assert.equal(dec.dtlsFpHex, nonceHex);
  assert.equal(await verifyInviteSignature(dec), true);

  // Manomettere anche un solo char del nonce rompe la firma ECDSA
  const fakeNonce = (nonceHex[0] === 'a' ? 'b' : 'a') + nonceHex.slice(1);
  const tampered = await encodePayload('I', {
    ecdhPub: alice.ecdhPubRaw,
    ephPub,
    pk: alice.ecdsaPubRaw,
    dtlsFpHex: fakeNonce,
    alias: alice.alias,
    sdp: makeWssOnlySdp(fakeNonce, 'offer'),
    sig: dec.sig,
    ts: dec.ts,
  });
  assert.equal(await verifyInviteSignature(await decodePayload(tampered)), false);
});

await check('host(WSS) + join(auto-detect anche con RTCPeerConnection definito) + Double Ratchet E2E', async () => {
  const alice = await makeTestIdentity('Alice');
  const bob = await makeTestIdentity('Bob');
  const hub = createMemoryHub();

  const origRtc = globalThis.RTCPeerConnection;
  let host, join, readyHost, readyBob;
  try {
    const hostTask = hostConnection(alice, {
      wssOnly: true,
      wssTransportFactory: () => hub.makeTransport(),
    });
    host = await hostTask;
    assert.equal(host.pc, null);
    assert.equal(host.wssOnly, true);
    assert.ok(host.invite.startsWith('UC3I.'));

    // Simula peer NON-Tor (WebRTC disponibile): deve rilevare off.wssOnly senza toccare RTCPeerConnection
    globalThis.RTCPeerConnection = function ShouldNeverBeCalled() {
      throw new Error('RTCPeerConnection non doveva essere invocato');
    };

    join = await joinConnection(bob, host.invite, {
      wssOnly: false,
      wssTransportFactory: () => hub.makeTransport(),
    });
    assert.equal(join.pc, null);
    assert.equal(join.wssOnly, true);
    assert.equal(join.offerWssOnly, true);
    assert.ok(join.answerInvite.startsWith('UC3A.'));

    const bobReadyPromise = join.waitReady();
    const hostReadyPromise = host.complete(join.answerInvite);
    [readyHost, readyBob] = await Promise.all([hostReadyPromise, bobReadyPromise]);

    assert.equal(readyHost.pc, null);
    assert.equal(readyBob.pc, null);
    assert.equal(readyHost.channel.isWssOnly, true);
    assert.equal(readyBob.channel.isWssOnly, true);
    assert.equal(readyHost.channel.readyState, 'open');
    assert.equal(readyBob.channel.readyState, 'open');

    const bobGot = [];
    readyBob.channel.addEventListener('message', (ev) => bobGot.push(JSON.parse(ev.data)));
    const aliceGot = [];
    readyHost.channel.addEventListener('message', (ev) => aliceGot.push(JSON.parse(ev.data)));

    const f1 = await encryptMessage(readyHost.session, 'ciao su Tor WSS');
    readyHost.channel.send(JSON.stringify({ t: 'msg', n: f1.n, ct: Buffer.from(f1.ct).toString('base64'), dh: f1.dh, pn: f1.pn }));

    await new Promise((r) => setTimeout(r, 30));
    assert.equal(bobGot.length, 1);
    const pt1 = await decryptMessage(readyBob.session, {
      ...bobGot[0],
      ct: new Uint8Array(Buffer.from(bobGot[0].ct, 'base64')),
    });
    assert.equal(pt1, 'ciao su Tor WSS');

    const f2 = await encryptMessage(readyBob.session, 'ricevuto e2e!');
    readyBob.channel.send(JSON.stringify({ t: 'msg', n: f2.n, ct: Buffer.from(f2.ct).toString('base64'), dh: f2.dh, pn: f2.pn }));

    await new Promise((r) => setTimeout(r, 30));
    assert.equal(aliceGot.length, 1);
    const pt2 = await decryptMessage(readyHost.session, {
      ...aliceGot[0],
      ct: new Uint8Array(Buffer.from(aliceGot[0].ct, 'base64')),
    });
    assert.equal(pt2, 'ricevuto e2e!');
  } finally {
    if (origRtc === undefined) delete globalThis.RTCPeerConnection;
    else globalThis.RTCPeerConnection = origRtc;
    try { readyHost?.channel?.close(); } catch {}
    try { readyBob?.channel?.close(); } catch {}
    try { readyHost?.session && destroySession(readyHost.session); } catch {}
    try { readyBob?.session && destroySession(readyBob.session); } catch {}
  }
});

await check('WssChannel: bufferizza frame arrivati prima di addEventListener(message) e sincronizza join anticipato', async () => {
  const hub = createMemoryHub();
  const nA = toHex(crypto.getRandomValues(new Uint8Array(32)));
  const nB = toHex(crypto.getRandomValues(new Uint8Array(32)));
  const roomId = await deriveWssChatRoomId(nA, nB);

  const chA = new WssChannel({ roomId, transport: hub.makeTransport(), helloIntervalMs: 30, pingIntervalMs: 60000 });
  const chB = new WssChannel({ roomId, transport: hub.makeTransport(), helloIntervalMs: 30, pingIntervalMs: 60000 });

  await chB.connect(); // B entra prima
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(chB.readyState, 'connecting');

  await chA.connect();
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(chA.readyState, 'open');
  assert.equal(chB.readyState, 'open');

  // A invia PRIMA che B agganci listener 'message'
  chA.send('early-1');
  chA.send('early-2');
  await new Promise((r) => setTimeout(r, 20));

  const got = [];
  chB.addEventListener('message', (ev) => got.push(ev.data));
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(got, ['early-1', 'early-2']);

  chA.close();
  chB.close();
});

await check('bufferedAmount: cresce con gli invii e torna a zero quando sono partiti', async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const ch = new WssChannel({ roomId: 'c'.repeat(32), transport: { publish: () => gate, close() {} } });
  ch.readyState = 'open';
  ch.send('x'.repeat(1000));
  ch.send('y'.repeat(500));
  assert.equal(ch.bufferedAmount, 1500);
  release();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(ch.bufferedAmount, 0);
  ch.close(false);
});

await check('RoomDO live:true: broadcast a peer senza echo al mittente e ZERO persistenza SQLite/blobs', async () => {
  const sentToSender = [];
  const sentToPeer = [];
  const wsSender = { send: (d) => sentToSender.push(d) };
  const wsPeer = { send: (d) => sentToPeer.push(d) };
  let storagePuts = 0;

  const state = {
    storage: {
      get: async () => undefined,
      put: async () => { storagePuts++; },
      delete: async () => false,
    },
    getWebSockets: () => [wsSender, wsPeer],
  };
  const roomDo = new RoomDO(state);
  const env = { ROOMS: { idFromName: () => 'r1', get: () => roomDo } };
  const id = 'b'.repeat(32);

  await roomDo.webSocketMessage(wsSender, JSON.stringify({ blob: 'enc-frame-live', live: true }));
  assert.equal(sentToSender.length, 0, 'niente echo al mittente');
  assert.equal(sentToPeer.length, 1);
  assert.equal(JSON.parse(sentToPeer[0]).blob, 'enc-frame-live');
  assert.equal(storagePuts, 0, 'messaggi chat live:true non devono toccare storage');

  const pollAfterLive = await nodeWorker.fetch(new Request(`https://n.test/room/${id}/poll?after=-1`), env);
  assert.equal(pollAfterLive.status, 204, 'nessun blob residuo nella stanza dopo live:true');

  // Messaggi normali (senza live) devono continuare a persistere per /poll
  await nodeWorker.fetch(new Request(`https://n.test/room/${id}/push`, {
    method: 'POST', body: JSON.stringify({ blob: 'UCB2.signaling' }),
  }), env);
  const pollSignaling = await nodeWorker.fetch(new Request(`https://n.test/room/${id}/poll?after=-1`), env);
  assert.equal(pollSignaling.status, 200);
  assert.equal((await pollSignaling.json()).blob, 'UCB2.signaling');
});

console.log(`\n${passed} test passati, ${failed} falliti`);
process.exit(failed ? 1 : 0);
