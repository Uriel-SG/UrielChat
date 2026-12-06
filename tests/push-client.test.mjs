/**
 * Test del client push (public/js/net/push.js) — INTEGRAZIONE col Worker.
 *
 * La proprietà che conta: il token di sveglia è calcolato in modo INDIPENDENTE
 * dai due dispositivi (stesso segreto ECDH) e il server riconosce l'hash. Qui si
 * fanno parlare davvero il client e il modulo Worker (in memoria), con un finto
 * servizio push: nessuna rete.
 *
 * Verifica anche le proprietà di privacy: al server non vanno mai chiavi,
 * impronte o il token in chiaro nella registrazione (solo sha256), e l'avviso
 * di chiamata contiene solo il token.
 */
import { strict as assert } from 'node:assert';
import pushWorker from '../worker/src/push.mjs';
import {
  wakeToken, wakeTokenHash, tokenHashes, enablePush, disablePush, unregisterContactPush,
  wakeContact, probePush, pushBase, pushSupported, loadPushConfig, savePushConfig,
} from '../public/js/net/push.js';
import { toHex } from '../public/js/crypto/util.js';

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

const b64url = (bytes) => Buffer.from(bytes).toString('base64url');

/** Identità finta ma con chiavi ECDH VERE (la derivazione dev'essere reale). */
async function makeIdentity() {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  return { ecdhPriv: pair.privateKey, ecdhPubRaw: pub, ecdhPub: toHex(pub) };
}

function fakeStorage() {
  const map = new Map();
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
  };
}

/** Registrazione push finta: spia le opzioni e restituisce una sottoscrizione. */
function fakeRegistration(subscription = null) {
  const reg = {
    options: null,
    unsubscribed: false,
    sub: null,
    pushManager: {
      async getSubscription() { return reg.sub; },
      async subscribe(opts) {
        reg.options = opts;
        reg.sub = {
          toJSON: () => subscription,
          async unsubscribe() { reg.unsubscribed = true; reg.sub = null; return true; },
        };
        return reg.sub;
      },
    },
  };
  return reg;
}

/* --- VAPID e servizio push finti --- */
const vapidPair = await crypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const vapidPub = new Uint8Array(await crypto.subtle.exportKey('raw', vapidPair.publicKey));
const vapidJwk = await crypto.subtle.exportKey('jwk', vapidPair.privateKey);
const vapidPublicB64 = b64url(vapidPub);
const serverEnv = {
  VAPID_PRIVATE_JWK: JSON.stringify(vapidJwk),
  VAPID_PUBLIC: vapidPublicB64,
  VAPID_SUBJECT: 'mailto:test@urielchat.local',
};

let pushInviato = 0;
let pushStatus = 201;
globalThis.fetch = async () => { pushInviato++; return new Response('', { status: pushStatus }); };

/** fetch che parla col modulo Worker (come fa il dev server con /push). */
const workerFetch = (url, init) => pushWorker.fetch(new Request(url, init), serverEnv);

const SUB = {
  endpoint: 'https://fcm.googleapis.com/fcm/send/xyz',
  keys: { p256dh: 'p'.repeat(40), auth: 'a'.repeat(20) },
};
const URL_PUSH = 'https://push.test';

await check('pushBase: solo https, senza barra finale', () => {
  assert.equal(pushBase('https://push.test/'), 'https://push.test');
  assert.equal(pushBase('  https://a.b/c/  '), 'https://a.b/c');
  assert.throws(() => pushBase('http://push.test'), /https/);
  assert.throws(() => pushBase(''), /https/);
});

await check('token di sveglia: chi chiama e chi va svegliato lo calcolano UGUALE da soli', async () => {
  const a = await makeIdentity();
  const b = await makeIdentity();
  const tA = await wakeToken(a, { ecdhPub: b.ecdhPub });        // A vuole svegliare B
  const tB = await wakeToken(b, { ecdhPub: a.ecdhPub }, 'me');  // B registra "chi mi sveglia è A"
  assert.equal(tA, tB, 'stesso segreto ECDH + stesso destinatario ⇒ stesso token');
  assert.ok(tA.length >= 16 && /^[A-Za-z0-9_-]+$/.test(tA), 'formato base64url');

  const c = await makeIdentity();
  const altro = await wakeToken(a, { ecdhPub: c.ecdhPub });
  assert.notEqual(altro, tA, 'coppie diverse ⇒ token diversi');
});

await check('token DIREZIONALE: A→B e B→A diversi (entrambi attivi non si sovrascrivono)', async () => {
  const a = await makeIdentity();
  const b = await makeIdentity();
  const aSvegliaB = await wakeToken(a, { ecdhPub: b.ecdhPub });
  const bSvegliaA = await wakeToken(b, { ecdhPub: a.ecdhPub });
  assert.notEqual(aSvegliaB, bSvegliaA);
  const [hashDiA] = await tokenHashes(a, [{ ecdhPub: b.ecdhPub }]);
  const [hashDiB] = await tokenHashes(b, [{ ecdhPub: a.ecdhPub }]);
  assert.notEqual(hashDiA, hashDiB, 'due registrazioni distinte sul server');
  assert.equal(hashDiB, await wakeTokenHash(aSvegliaB), 'A sveglia proprio B');
  assert.equal(hashDiA, await wakeTokenHash(bSvegliaA), 'B sveglia proprio A');
});

await check('il token non è mai in chiaro sul server: si registra solo l hash', async () => {
  const a = await makeIdentity();
  const b = await makeIdentity();
  const hashes = await tokenHashes(b, [{ ecdhPub: a.ecdhPub }]);
  assert.equal(hashes.length, 1);
  assert.match(hashes[0], /^[a-f0-9]{64}$/);
  const token = await wakeToken(b, { ecdhPub: a.ecdhPub }, 'me');
  assert.equal(hashes[0], await wakeTokenHash(token), 'hash coerente col token');
  assert.ok(!hashes[0].includes(token), 'l hash non contiene il token');
});

await check('enablePush: sottoscrive (userVisibleOnly + VAPID) e registra i contatti', async () => {
  const a = await makeIdentity();
  const c = await makeIdentity();
  const b = await makeIdentity();
  const reg = fakeRegistration(SUB);
  const store = fakeStorage();
  const out = await enablePush({
    url: URL_PUSH + '/', vapid: vapidPublicB64, identity: b,
    contacts: [{ ecdhPub: a.ecdhPub }, { ecdhPub: a.ecdhPub }, { ecdhPub: c.ecdhPub }, { alias: 'senza chiave' }],
    registration: reg, notification: { permission: 'granted' },
    fetchImpl: workerFetch, store, supported: true,
  });
  assert.equal(out.contacts, 2, 'solo i contatti con chiave, senza duplicati');
  assert.equal(out.count, 2, 'il server ha accettato 2 hash');
  assert.equal(reg.options.userVisibleOnly, true, 'obbligatorio: notifica visibile');
  assert.equal(reg.options.applicationServerKey.length, 65, 'chiave VAPID P-256 non compressa');
  assert.equal(b64url(reg.options.applicationServerKey), vapidPublicB64, 'VAPID corretta');
  const cfg = loadPushConfig(store);
  assert.equal(cfg.on, true);
  assert.equal(cfg.url, URL_PUSH);
});

await check('chiamata ad app chiusa: il contatto registrato viene svegliato', async () => {
  const a = await makeIdentity();
  const b = await makeIdentity();
  const storeA = fakeStorage();
  savePushConfig({ url: URL_PUSH, vapid: vapidPublicB64, on: true }, storeA);

  pushInviato = 0;
  // prima che B si registri: il server non lo conosce
  assert.equal(await wakeContact({ identity: a, contact: { ecdhPub: b.ecdhPub }, fetchImpl: workerFetch, store: storeA }), 'unavailable');
  assert.equal(pushInviato, 0, 'nessun push senza registrazione');

  // B attiva l'opzione (registra l'hash del token di coppia)
  await enablePush({
    url: URL_PUSH, vapid: vapidPublicB64, identity: b, contacts: [{ ecdhPub: a.ecdhPub }],
    registration: fakeRegistration(SUB), notification: { permission: 'granted' },
    fetchImpl: workerFetch, store: fakeStorage(), supported: true,
  });

  // ora A sveglia B col token che ha calcolato dal lato suo
  assert.equal(await wakeContact({ identity: a, contact: { ecdhPub: b.ecdhPub }, fetchImpl: workerFetch, store: storeA }), 'ok');
  assert.equal(pushInviato, 1, 'deve partire esattamente un push');
});

await check('wakeContact: spento di default, e mai bloccante in caso di guasto', async () => {
  const a = await makeIdentity();
  const b = await makeIdentity();
  const spento = fakeStorage();
  assert.equal(await wakeContact({ identity: a, contact: { ecdhPub: b.ecdhPub }, store: spento }), 'off',
    'senza configurazione non si contatta nessun server');

  const storeA = fakeStorage();
  savePushConfig({ url: URL_PUSH, vapid: vapidPublicB64, on: true }, storeA);
  const rotto = async () => { throw new Error('rete giù'); };
  assert.equal(await wakeContact({ identity: a, contact: { ecdhPub: b.ecdhPub }, fetchImpl: rotto, store: storeA }), 'error');
});

await check('sottoscrizione scaduta: il client riceve "expired"', async () => {
  const a = await makeIdentity();
  const b = await makeIdentity();
  const storeA = fakeStorage();
  savePushConfig({ url: URL_PUSH, vapid: vapidPublicB64, on: true }, storeA);
  await enablePush({
    url: URL_PUSH, vapid: vapidPublicB64, identity: b, contacts: [{ ecdhPub: a.ecdhPub }],
    registration: fakeRegistration(SUB), notification: { permission: 'granted' },
    fetchImpl: workerFetch, store: fakeStorage(), supported: true,
  });
  pushStatus = 410;   // il servizio push dice: sottoscrizione non più valida
  assert.equal(await wakeContact({ identity: a, contact: { ecdhPub: b.ecdhPub }, fetchImpl: workerFetch, store: storeA }), 'expired');
  pushStatus = 201;
});

await check('disablePush: disiscrive dal server e annulla la sottoscrizione', async () => {
  const a = await makeIdentity();
  const b = await makeIdentity();
  const reg = fakeRegistration(SUB);
  const store = fakeStorage();
  await enablePush({
    url: URL_PUSH, vapid: vapidPublicB64, identity: b, contacts: [{ ecdhPub: a.ecdhPub }],
    registration: reg, notification: { permission: 'granted' },
    fetchImpl: workerFetch, store, supported: true,
  });
  const storeA = fakeStorage();
  savePushConfig({ url: URL_PUSH, vapid: vapidPublicB64, on: true }, storeA);
  assert.equal(await wakeContact({ identity: a, contact: { ecdhPub: b.ecdhPub }, fetchImpl: workerFetch, store: storeA }), 'ok');

  await disablePush({ url: URL_PUSH, identity: b, contacts: [{ ecdhPub: a.ecdhPub }], registration: reg, fetchImpl: workerFetch, store });
  assert.equal(reg.unsubscribed, true, 'la sottoscrizione va annullata');
  assert.equal(loadPushConfig(store).on, false, 'la configurazione torna spenta');
  assert.equal(await wakeContact({ identity: a, contact: { ecdhPub: b.ecdhPub }, fetchImpl: workerFetch, store: storeA }), 'unavailable',
    'dopo la disiscrizione non si viene più svegliati');
});

await check('enablePush: VAPID mancante o browser non supportato → errore chiaro', async () => {
  const b = await makeIdentity();
  await assert.rejects(() => enablePush({ url: URL_PUSH, vapid: '', identity: b, supported: true }), /VAPID/);
  await assert.rejects(
    () => enablePush({ url: URL_PUSH, vapid: vapidPublicB64, identity: b, supported: false }),
    /non supporta/);
});

await check('pushSupported: in Node (senza PushManager) è falso', () => {
  assert.equal(pushSupported(), false);
});

await check('probePush: segnala server raggiungibile e chiavi presenti', async () => {
  const info = await probePush(URL_PUSH, { fetchImpl: workerFetch });
  assert.equal(info.ok, true);
  assert.equal(info.vapid, true);
  const senzaVapid = (url, init) => pushWorker.fetch(new Request(url, init), {});
  await assert.rejects(() => probePush(URL_PUSH, { fetchImpl: senzaVapid }), /VAPID/);
});

await check('C-3: unregisterContactPush revoca il singolo contatto rimosso', async () => {
  const a = await makeIdentity();
  const b = await makeIdentity();
  const storeB = fakeStorage();
  await enablePush({
    url: URL_PUSH, vapid: vapidPublicB64, identity: b, contacts: [{ ecdhPub: a.ecdhPub }],
    registration: fakeRegistration(SUB), notification: { permission: 'granted' },
    fetchImpl: workerFetch, store: storeB, supported: true,
  });
  const storeA = fakeStorage();
  savePushConfig({ url: URL_PUSH, vapid: vapidPublicB64, on: true }, storeA);
  assert.equal(await wakeContact({ identity: a, contact: { ecdhPub: b.ecdhPub }, fetchImpl: workerFetch, store: storeA }), 'ok');
  await unregisterContactPush({ identity: b, contact: { ecdhPub: a.ecdhPub }, fetchImpl: workerFetch, store: storeB });
  assert.equal(await wakeContact({ identity: a, contact: { ecdhPub: b.ecdhPub }, fetchImpl: workerFetch, store: storeA }), 'unavailable');
});

await check('M-3: disablePush disiscrive localmente anche senza URL server', async () => {
  const b = await makeIdentity();
  const reg = fakeRegistration(SUB);
  await reg.pushManager.subscribe({ userVisibleOnly: true });
  const store = fakeStorage();
  savePushConfig({ url: '', vapid: '', on: true }, store);
  await disablePush({ url: '', identity: b, contacts: [], registration: reg, store });
  assert.equal(reg.unsubscribed, true);
  assert.equal(loadPushConfig(store).on, false);
});

console.log(`\npush (client+worker): ${passed} passati, ${failed} falliti`);
if (failed) process.exit(1);
