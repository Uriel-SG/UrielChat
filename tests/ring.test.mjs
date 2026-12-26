/**
 * Test dello squillo per i contatti salvati (public/js/net/ring.js).
 */
import { strict as assert } from 'node:assert';
import { RingListener, makeRing, verifyRing } from '../public/js/net/ring.js';
import { encodePayload, fingerprintOf } from '../public/js/net/invite.js';
import { sealEnvelope } from '../public/js/net/envelope.js';
import { deriveSecretCallRooms } from '../public/js/net/rendezvous.js';
import { toHex } from '../public/js/crypto/util.js';

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}
// Attende che le buste consegnate siano state elaborate DAVVERO: con un'attesa
// fissa (15 ms) la suite falliva a caso quando la CPU era occupata.
const inFlight = [];
const wait = () => Promise.all(inFlight.splice(0));

const DTLS_FP_HEX = '3af19c02779e5d1b44c82f6a9103bd5e2c7f41a088126d3be59f4c07aa31d264';
const DTLS_FP_COLON = DTLS_FP_HEX.match(/../g).map((b) => b.toUpperCase()).join(':');
const CHROME_SDP = [
  'v=0',
  'o=- 4611731400430051336 2 IN IP4 127.0.0.1',
  's=-',
  't=0 0',
  'a=group:BUNDLE 0',
  'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
  'c=IN IP4 0.0.0.0',
  'a=ice-ufrag:EsAw',
  'a=ice-pwd:P2uYro0UCOQ4zxjKXaWCBui1',
  'a=fingerprint:sha-256 ' + DTLS_FP_COLON,
  'a=setup:actpass',
  'a=mid:0',
  'a=sctp-port:5000',
  'a=candidate:1 1 udp 2122260223 192.168.1.23 54321 typ host',
  '',
].join('\r\n');

const point = () => new Uint8Array([0x04, ...crypto.getRandomValues(new Uint8Array(64))]);

async function makeFullIdentity(alias) {
  const sign = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const ecdh = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const ecdsaPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', sign.publicKey));
  const ecdhPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', ecdh.publicKey));
  const fp = await fingerprintOf(ecdsaPubRaw, ecdhPubRaw);
  return {
    alias,
    fingerprint: fp,
    ecdsaPubRaw,
    ecdsaPriv: sign.privateKey,
    ecdhPubRaw,
    ecdhPubHex: toHex(ecdhPubRaw),
    ecdhPriv: ecdh.privateKey,
  };
}

async function makeSignedInvite(id, { alias = id.alias, fakeSig = null } = {}) {
  return encodePayload('I', {
    ecdhPub: id.ecdhPubRaw,
    ephPub: point(),
    pk: id.ecdsaPubRaw,
    dtlsFpHex: DTLS_FP_HEX,
    alias,
    sdp: CHROME_SDP,
    ...(fakeSig
      ? { sig: fakeSig }
      : { signFn: async (d) => new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, id.ecdsaPriv, d)) }),
  });
}

class FakeTransport {
  constructor() { this.subs = new Map(); this.republishMs = 0; }
  async subscribe(roomId, cb) { this.subs.set(roomId, cb); return () => this.subs.delete(roomId); }
  async publish() {}
  close() {}
  deliver(roomId, envelope) { const cb = this.subs.get(roomId); if (cb) cb(envelope); }
}

const me = await makeFullIdentity('Me');
const bob = await makeFullIdentity('Bob');
const carol = await makeFullIdentity('Carol');
const contact = { alias: 'Bob', fingerprint: bob.fingerprint, ecdhPub: bob.ecdhPubHex };
const contactCarol = { alias: 'Carol', fingerprint: carol.fingerprint, ecdhPub: carol.ecdhPubHex };
const rooms = await deriveSecretCallRooms(me, contact);

async function setup(contacts = [contact]) {
  const transport = new FakeTransport();
  const calls = [];
  const listener = new RingListener({
    transport, identity: me, onCall: (c, meta) => calls.push({ c, meta }),
  });
  const onEnvelope = listener._onEnvelope.bind(listener);
  listener._onEnvelope = (...args) => {
    const done = onEnvelope(...args);
    inFlight.push(done);
    return done;
  };
  await listener.setContacts(contacts);
  return { transport, calls, listener };
}

async function deliverCode(transport, code, sender = bob, roomId = rooms.offer) {
  transport.deliver(roomId, await sealEnvelope(me.ecdhPubHex, roomId, code, sender));
  await wait();
}

await check('un invito firmato del contatto atteso produce UNO squillo (nome da rubrica)', async () => {
  const { transport, calls } = await setup();
  await deliverCode(transport, await makeSignedInvite(bob, { alias: 'NomeFalso' }));
  assert.equal(calls.length, 1);
  assert.equal(calls[0].c.fingerprint, bob.fingerprint);
  assert.equal(calls[0].meta.alias, 'Bob');
});

await check('C-1: invito con fingerprint giusto ma FIRMA FALSA ignorato', async () => {
  const { transport, calls } = await setup();
  await deliverCode(transport, await makeSignedInvite(bob, { fakeSig: crypto.getRandomValues(new Uint8Array(64)) }));
  assert.equal(calls.length, 0, 'invito non firmato non deve far squillare');
});

await check('ripubblicazione della stessa busta: nessuno squillo doppio', async () => {
  const { transport, calls } = await setup();
  const env = await sealEnvelope(me.ecdhPubHex, rooms.offer, await makeSignedInvite(bob), bob);
  transport.deliver(rooms.offer, env); await wait();
  transport.deliver(rooms.offer, env); await wait();
  transport.deliver(rooms.offer, env); await wait();
  assert.equal(calls.length, 1);
});

await check('invito di un TERZO (o eco proprio): ignorato', async () => {
  const { transport, calls } = await setup();
  await deliverCode(transport, await makeSignedInvite(carol), carol);
  await deliverCode(transport, await makeSignedInvite(me), me);
  assert.equal(calls.length, 0);
});

await check('busta anonima o manomessa o altra stanza: ignorata', async () => {
  const { transport, calls } = await setup();
  const code = await makeSignedInvite(bob);
  const anon = await sealEnvelope(me.ecdhPubHex, rooms.offer, code); // senza sender!
  transport.deliver(rooms.offer, anon); await wait();
  const env = await sealEnvelope(me.ecdhPubHex, rooms.offer, code, bob);
  transport.deliver(rooms.offer, env.slice(0, -4) + 'AAAA'); await wait();
  transport.deliver(rooms.offer, await sealEnvelope(me.ecdhPubHex, 'b'.repeat(32), code, bob)); await wait();
  assert.equal(calls.length, 0);
});

await check('contatti senza chiave di scambio: nessuna iscrizione', async () => {
  const { transport } = await setup([{ alias: 'Vecchio', fingerprint: 'c'.repeat(64), ecdhPub: null }]);
  assert.equal(transport.subs.size, 0);
});

await check('più contatti: iscrizione sulle 3 finestre per ciascuno', async () => {
  const { transport } = await setup([contact, contactCarol]);
  assert.equal(transport.subs.size, 6);
});

await check('stop() e setContacts([]): chiudono tutte le iscrizioni', async () => {
  const { transport, calls, listener } = await setup();
  await listener.setContacts([]);
  assert.equal(transport.subs.size, 0);
  await listener.add(contactCarol);
  assert.equal(transport.subs.size, 3);
  const rooms2 = await deriveSecretCallRooms(me, contactCarol);
  await deliverCode(transport, await makeSignedInvite(carol), carol, rooms2.offer);
  assert.equal(calls.length, 1);
  listener.stop();
  assert.equal(transport.subs.size, 0);
});

await check('squillo firmato UCR1: valido e anti-terzi / anti-manomissione', async () => {
  const { transport, calls } = await setup();
  await deliverCode(transport, await makeRing(bob, rooms.offer), bob, rooms.offer);
  assert.equal(calls.length, 1);
  await deliverCode(transport, await makeRing(carol, rooms.offer), carol, rooms.offer);
  assert.equal(calls.length, 1);
  const code = await makeRing(bob, rooms.offer);
  await deliverCode(transport, code.slice(0, -6) + 'AAAAAA', bob, rooms.offer);
  assert.equal(calls.length, 1);
});

await check('squillo + invito della stessa chiamata: UNA notifica (cooldown)', async () => {
  const { transport, calls } = await setup();
  await deliverCode(transport, await makeRing(bob, rooms.offer), bob, rooms.offer);
  await deliverCode(transport, await makeSignedInvite(bob), bob, rooms.offer);
  assert.equal(calls.length, 1);
});

await check('verifyRing: rifiuta squilli scaduti o malformati', async () => {
  const code = await makeRing(bob, rooms.offer);
  await assert.rejects(() => verifyRing(contact, rooms.offer, code, { now: Date.now() + 5 * 60 * 1000 }), /scaduto/);
  await assert.rejects(() => verifyRing(contact, rooms.offer, 'UC3I.abc'), /non è uno squillo/);
  await assert.rejects(() => verifyRing(contact, rooms.offer, 'UCR1.!!'), /base64url/);
});

await check('app aperta per ore: le stanze seguono la rotazione oraria', async () => {
  const realNow = Date.now;
  const start = realNow();
  try {
    const { transport, calls, listener } = await setup();
    const old = [...transport.subs.keys()];
    for (const h of [1, 2, 3, 9]) {
      Date.now = () => start + h * 3600000;
      await listener.refreshEpoch();
      const now = await deriveSecretCallRooms(me, contact);
      assert.deepEqual([...transport.subs.keys()].sort(), [...now.listenOffers].sort(), h + 'h: solo le 3 stanze correnti');
      await deliverCode(transport, await makeRing(bob, now.offer), bob, now.offer);
      assert.equal(calls.length, [1, 2, 3, 9].indexOf(h) + 1, 'squillo dopo ' + h + 'h');
    }
    assert.ok(old.every((r) => !transport.subs.has(r)));
  } finally { Date.now = realNow; }
});

await check('rotazione con rete assente: tiene le stanze vecchie e ritenta', async () => {
  const { transport, listener } = await setup();
  const later = Date.now() + 5 * 3600000;
  const subscribe = transport.subscribe;
  transport.subscribe = async () => { throw new Error('offline'); };
  await listener.refreshEpoch(later);
  assert.equal(transport.subs.size, 3);
  transport.subscribe = subscribe;
  await listener.refreshEpoch(later);
  const { listenOffers } = await deriveSecretCallRooms(me, contact, later);
  assert.deepEqual([...transport.subs.keys()].sort(), [...listenOffers].sort());
  listener.stop();
  assert.equal(transport.subs.size, 0);
});

console.log(`\n${passed} test passati, ${failed} falliti`);
process.exit(failed ? 1 : 0);
