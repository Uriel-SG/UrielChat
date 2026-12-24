/**
 * Suite di test per Punto 4:
 *  - SHA3-256, SHA3-512, SHAKE128, SHAKE256 vs Node/NIST KAT
 *  - FIPS 203 ML-KEM-768: KeyGen, Encaps, Decaps, seed deterministici, mod-check ek, FO implicit rejection
 *  - Sessione Double Ratchet ibrida PQ (mixPqSecret + in-flight pre-PQ + post-PQ ratchet)
 *  - Vault cifrato con WebAuthn PRF + PIN + Duress PIN
 */
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  sha3_256, sha3_512, shake128, shake256,
  mlKem768KeyGen, mlKem768Encaps, mlKem768Decaps,
  ML_KEM_768_EK_BYTES, ML_KEM_768_DK_BYTES, ML_KEM_768_CT_BYTES, ML_KEM_768_SS_BYTES,
} from '../public/js/crypto/ml-kem-768.js';
import {
  makeHandshake, finishHandshake, encryptMessage, decryptMessage, mixPqSecret, beginPqUpgrade, destroySession,
} from '../public/js/crypto/session.js';
import { toHex, sha256, concat } from '../public/js/crypto/util.js';

function test(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => console.log('  ok ', name))
    .catch((err) => { console.error('  FAIL', name, '->', err); throw err; });
}

/* ---------- 1. SHA3 / SHAKE vs NIST & node:crypto ---------- */

await test('SHA3-256 / SHA3-512 / SHAKE128 / SHAKE256 (NIST KAT & multi-block)', async () => {
  const empty = new Uint8Array(0);
  assert.equal(
    toHex(sha3_256(empty)),
    'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a',
  );
  assert.equal(
    toHex(sha3_512(empty)),
    'a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26',
  );
  assert.equal(toHex(shake128(empty, 32)), createHash('shake128', { outputLength: 32 }).update(empty).digest('hex'));
  assert.equal(toHex(shake256(empty, 64)), createHash('shake256', { outputLength: 64 }).update(empty).digest('hex'));

  // Input > rate (400 byte) + squeeze multi-blocco (512 byte)
  const big = new Uint8Array(400);
  for (let i = 0; i < big.length; i++) big[i] = (i * 7 + 3) & 0xff;
  assert.equal(toHex(sha3_256(big)), createHash('sha3-256').update(big).digest('hex'));
  assert.equal(toHex(sha3_512(big)), createHash('sha3-512').update(big).digest('hex'));
  assert.equal(toHex(shake128(big, 512)), createHash('shake128', { outputLength: 512 }).update(big).digest('hex'));
  assert.equal(toHex(shake256(big, 512)), createHash('shake256', { outputLength: 512 }).update(big).digest('hex'));
});

/* ---------- 2. FIPS 203 ML-KEM-768 ---------- */

await test('ML-KEM-768: dimensioni FIPS 203, round-trip multipli e seed deterministico', async () => {
  const seed = new Uint8Array(64);
  for (let i = 0; i < 64; i++) seed[i] = i;
  const kp1 = mlKem768KeyGen(seed);
  const kp2 = mlKem768KeyGen(seed);
  assert.equal(kp1.ek.length, ML_KEM_768_EK_BYTES);
  assert.equal(kp1.dk.length, ML_KEM_768_DK_BYTES);
  assert.equal(toHex(kp1.ek), toHex(kp2.ek));
  assert.equal(toHex(kp1.dk), toHex(kp2.dk));

  for (let round = 0; round < 5; round++) {
    const kp = mlKem768KeyGen();
    const { ct, ss } = mlKem768Encaps(kp.ek);
    assert.equal(ct.length, ML_KEM_768_CT_BYTES);
    assert.equal(ss.length, ML_KEM_768_SS_BYTES);
    const ssDec = mlKem768Decaps(kp.dk, ct);
    assert.equal(ssDec.length, ML_KEM_768_SS_BYTES);
    assert.equal(toHex(ssDec), toHex(ss));
  }
});

await test('ML-KEM-768: rigetto ek non valida (§7.2 modulus check) e implicit rejection FO', async () => {
  const { ek, dk } = mlKem768KeyGen();
  const { ct, ss } = mlKem768Encaps(ek);

  // Coefficiente 12-bit >= 3329 nella prima coppia di byte (0xffff => 4095)
  const badEk = ek.slice();
  badEk[0] = 0xff;
  badEk[1] = 0xff;
  assert.throws(() => mlKem768Encaps(badEk), /coefficiente >= q/);

  // Ciphertext manomesso -> non deve lanciare ma deve produrre una chiave implicita diversa da ss
  const badCt = ct.slice();
  badCt[17] ^= 0x40;
  const rejectedSs = mlKem768Decaps(dk, badCt);
  assert.equal(rejectedSs.length, 32);
  assert.notEqual(toHex(rejectedSs), toHex(ss));
  // Il rigetto implicito deve essere deterministico sullo stesso ct corrotto
  assert.equal(toHex(mlKem768Decaps(dk, badCt)), toHex(rejectedSs));
});

/* ---------- 3. Sessione ibrida PQ (Double Ratchet + ML-KEM-768) ---------- */

async function mkId() {
  const ecdsa = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const ecdh = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const ecdsaPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', ecdsa.publicKey));
  const ecdhPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', ecdh.publicKey));
  const fp = toHex(await sha256(concat(ecdsaPubRaw, ecdhPubRaw)));
  return {
    ecdsaPriv: ecdsa.privateKey,
    ecdsaPubRaw,
    ecdhPriv: ecdh.privateKey,
    ecdhPubRaw,
    fingerprint: fp,
  };
}

await test('Sessione ibrida PQ: upgrade in-band + messaggi pre-PQ e post-PQ + zeroize', async () => {
  const aliceId = await mkId();
  const bobId = await mkId();
  const hsA = await makeHandshake(aliceId);
  const hsB = await makeHandshake(bobId);

  const sessA = await finishHandshake(aliceId, hsA, hsB, bobId.ecdsaPubRaw, bobId.fingerprint, true);
  const sessB = await finishHandshake(bobId, hsB, hsA, aliceId.ecdsaPubRaw, aliceId.fingerprint, false);

  // Initiator avvia ML-KEM-768
  const { ek, dk } = mlKem768KeyGen();
  sessA.pqPendingDk = dk;
  const fInit = await encryptMessage(sessA, JSON.stringify({ k: 'pq-init', ek: Array.from(ek) }));

  // Messaggio utente in-flight prima che Bob finisca l'incapsulamento
  const fInFlight = await encryptMessage(sessA, 'ciao-prima-di-pq');

  // Bob decifra pq-init, incapsula, manda pq-resp e mixa ss
  const initObj = JSON.parse(await decryptMessage(sessB, fInit));
  const { ct, ss: ssB } = mlKem768Encaps(new Uint8Array(initObj.ek));
  const fResp = await encryptMessage(sessB, JSON.stringify({ k: 'pq-resp', ct: Array.from(ct) }));
  await mixPqSecret(sessB, ssB);
  assert.equal(sessB.pqState, 'active');

  // Bob riceve comunque il messaggio in-flight pre-PQ senza perdere sincronia
  assert.equal(await decryptMessage(sessB, fInFlight), 'ciao-prima-di-pq');

  // Alice decifra pq-resp, decapsula, mixa ss, manda pq-ack
  const respObj = JSON.parse(await decryptMessage(sessA, fResp));
  const ssA = mlKem768Decaps(sessA.pqPendingDk, new Uint8Array(respObj.ct));
  sessA.pqPendingDk.fill(0);
  sessA.pqPendingDk = null;
  await mixPqSecret(sessA, ssA);
  assert.equal(sessA.pqState, 'active');

  const fAck = await encryptMessage(sessA, JSON.stringify({ k: 'pq-ack' }));
  assert.equal(JSON.parse(await decryptMessage(sessB, fAck)).k, 'pq-ack');

  // Scambio bidirezionale post-PQ (con DH ratchet completo basato sulla rootKey ibrida)
  const fB1 = await encryptMessage(sessB, 'risposta-post-quantum');
  assert.equal(await decryptMessage(sessA, fB1), 'risposta-post-quantum');
  const fA1 = await encryptMessage(sessA, 'conferma-double-ratchet-pq');
  assert.equal(await decryptMessage(sessB, fA1), 'conferma-double-ratchet-pq');

  // Secondo mixPqSecret bloccato
  await assert.rejects(() => mixPqSecret(sessA, new Uint8Array(32)), /già completato/);

  destroySession(sessA);
  destroySession(sessB);
});

await test('Upgrade PQ incrociato con messaggi in volo: le chiavi non divergono', async () => {
  const [aliceId, bobId] = [await mkId(), await mkId()];
  const [hsA, hsB] = [await makeHandshake(aliceId), await makeHandshake(bobId)];
  const A = await finishHandshake(aliceId, hsA, hsB, bobId.ecdsaPubRaw, bobId.fingerprint, true);
  const B = await finishHandshake(bobId, hsB, hsA, aliceId.ecdsaPubRaw, aliceId.fingerprint, false);
  const send = async (from, to, m) => assert.equal(await decryptMessage(to, await encryptMessage(from, m)), m);

  const { ek, dk } = mlKem768KeyGen();
  beginPqUpgrade(A, dk);
  const fInit = await encryptMessage(A, 'pq-init');
  // Bob svuota la coda PRIMA di leggere pq-init; Alice conferma in automatico
  assert.equal(await decryptMessage(A, await encryptMessage(B, 'in coda')), 'in coda');
  const fAck = await encryptMessage(A, 'ack');
  await decryptMessage(B, fInit);
  const { ct, ss } = mlKem768Encaps(ek);
  const fResp = await encryptMessage(B, 'pq-resp');
  await mixPqSecret(B, ss);
  assert.equal(await decryptMessage(B, fAck), 'ack');
  await send(B, A, 'sorpasso');   // arriva prima di pq-resp (canale non ordinato)
  assert.equal(await decryptMessage(A, fResp), 'pq-resp');
  await mixPqSecret(A, mlKem768Decaps(dk, ct));

  const before = toHex(A.dhSelf.pubRaw);
  for (let i = 0; i < 4; i++) { await send(A, B, 'a' + i); await send(B, A, 'b' + i); }
  assert.notEqual(toHex(A.dhSelf.pubRaw), before, 'dopo il mix il ratchet DH deve ripartire');
  assert.equal(toHex(A.rootKey), toHex(B.rootKey));
});

/* ---------- 4. Vault cifrato con WebAuthn PRF ---------- */

await test('Vault App Lock + WebAuthn PRF + Duress PIN', async () => {
  // Mock minimalista di localStorage + indexedDB + PublicKeyCredential
  const lsStore = new Map();
  globalThis.localStorage = {
    getItem: (k) => (lsStore.has(k) ? lsStore.get(k) : null),
    setItem: (k, v) => lsStore.set(k, String(v)),
    removeItem: (k) => lsStore.delete(k),
    key: (i) => Array.from(lsStore.keys())[i] ?? null,
    get length() { return lsStore.size; },
  };
  const originalKeys = Object.keys;
  // dbWipeAll usa localStorage keys via Object.keys(localStorage) in main.js; in Node Proxy garantisce Object.keys()
  globalThis.localStorage = new Proxy({}, {
    get(_, prop) {
      if (prop === 'getItem') return (k) => (lsStore.has(k) ? lsStore.get(k) : null);
      if (prop === 'setItem') return (k, v) => lsStore.set(k, String(v));
      if (prop === 'removeItem') return (k) => lsStore.delete(k);
      if (prop === 'length') return lsStore.size;
      return lsStore.get(prop);
    },
    ownKeys() { return Array.from(lsStore.keys()); },
    getOwnPropertyDescriptor(_, prop) {
      if (!lsStore.has(prop)) return undefined;
      return { enumerable: true, configurable: true, value: lsStore.get(prop) };
    },
  });

  const idbKv = new Map();
  let hasStore = false;
  const makeReq = (fn) => {
    const req = { result: undefined, error: null, onsuccess: null, onerror: null, onupgradeneeded: null, onblocked: null };
    queueMicrotask(() => {
      try { fn(req); } catch (e) { req.error = e; req.onerror?.(); }
    });
    return req;
  };
  globalThis.indexedDB = {
    open() {
      return makeReq((req) => {
        const db = {
          objectStoreNames: { contains: () => hasStore },
          createObjectStore: () => { hasStore = true; },
          close: () => {},
          transaction: () => ({
            objectStore: () => ({
              get: (k) => makeReq((r) => { r.result = idbKv.get(k); r.onsuccess?.(); }),
              put: (v, k) => makeReq((r) => { idbKv.set(k, v); r.result = k; r.onsuccess?.(); }),
              delete: (k) => makeReq((r) => { idbKv.delete(k); r.onsuccess?.(); }),
              clear: () => makeReq((r) => { idbKv.clear(); r.onsuccess?.(); }),
            }),
          }),
        };
        req.result = db;
        if (!hasStore) req.onupgradeneeded?.();
        req.onsuccess?.();
      });
    },
    deleteDatabase() {
      return makeReq((req) => { idbKv.clear(); hasStore = false; req.onsuccess?.(); });
    },
  };

  let prfSecret = new Uint8Array(32).fill(0x5a);
  const credRawId = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  globalThis.PublicKeyCredential = function PublicKeyCredential() {};
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: {
      credentials: {
        async create() {
          return {
            rawId: credRawId.slice().buffer,
            getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: prfSecret.slice().buffer } } }),
          };
        },
        async get() {
          return {
            rawId: credRawId.slice().buffer,
            getClientExtensionResults: () => ({ prf: { results: { first: prfSecret.slice().buffer } } }),
          };
        },
      },
    },
  });

  const vault = await import('../public/js/store/vault.js');
  assert.equal(vault.isBiometricSupported(), true);

  const sampleContact = [{
    alias: 'Bob',
    fingerprint: 'ab'.repeat(32),
    pk: '04' + 'cd'.repeat(64),
    ecdhPub: '04' + 'ef'.repeat(64),
  }];
  await vault.saveVaultContacts(sampleContact);
  await vault.setupLock({ pin: '1234', duressPin: '9999' });
  assert.equal(vault.isLockEnabled(), true);
  assert.equal(lsStore.has(vault.CONTACTS_KEY), false);

  await vault.enableBiometricLock({ pin: '1234', alias: 'Alice' });
  assert.equal(vault.isBiometricEnabled(), true);

  // Sblocco biometrico corretto
  assert.equal(await vault.unlockWithBiometric(), 'ok');
  const loaded = await vault.loadVaultContacts();
  assert.equal(loaded.length, 1);
  assert.equal(loaded[0].alias, 'Bob');

  // Output PRF diverso (biometria/dispositivo errato) deve fallire
  prfSecret = new Uint8Array(32).fill(0x99);
  assert.equal(await vault.unlockWithBiometric(), 'bad');

  // PIN normale continua a sbloccare e lockVault riblocca senza perdere la rubrica
  assert.equal(await vault.verifyPin('1234'), 'ok');
  assert.equal(vault.isVaultUnlocked(), true);
  vault.lockVault();
  assert.equal(vault.isVaultUnlocked(), false);
  assert.equal((await vault.loadVaultContacts()).length, 0);
  assert.equal(await vault.verifyPin('1234'), 'ok');
  assert.equal((await vault.loadVaultContacts()).length, 1);

  // Disabilitazione biometria
  vault.disableBiometricLock();
  assert.equal(vault.isBiometricEnabled(), false);

  // Duress PIN cancella tutto
  assert.equal(await vault.verifyPin('9999'), 'duress');
  assert.equal(vault.isLockEnabled(), false);
  assert.equal(idbKv.size, 0);
  void originalKeys;
});
