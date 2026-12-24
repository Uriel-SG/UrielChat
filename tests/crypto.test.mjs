/**
 * Test del Crypto Core di UrielChat (Node >= 20, WebCrypto nativo).
 * Non usano DOM: importano solo util.js e session.js.
 */
import { strict as assert } from 'node:assert';

const {
  toHex, fromHex, toB64url, fromB64url, concat, constantTimeEqual, sha256, safetyNumber,
} = await import('../public/js/crypto/util.js');
const {
  hkdf, makeHandshake, finishHandshake, encryptMessage, decryptMessage, pruneSkipped, destroySession,
} = await import('../public/js/crypto/session.js');

let passed = 0, failed = 0;
function check(name, fn) {
  return fn().then(() => { passed++; console.log('  ok -', name); })
    .catch((e) => { failed++; console.error('  FAIL -', name, '\n   ', e.message); });
}

/* ---------- util ---------- */

await check('hex roundtrip', async () => {
  const b = new Uint8Array([0, 1, 254, 255]);
  assert.deepEqual(fromHex(toHex(b)), b);
});

await check('base64url roundtrip', async () => {
  const b = new Uint8Array([0, 1, 2, 250, 251, 252]);
  assert.deepEqual(fromB64url(toB64url(b)), b);
});

await check('base64url: roundtrip per OGNI classe di lunghezza (regressione padding)', async () => {
  // Il padding dev'essere esatto: con len%4===2 il vecchio '=='.slice((len+3)%4)
  // aggiungeva un solo '=' e atob lanciava InvalidCharacterError (~25% dei codici).
  const classi = new Set();
  for (let n = 0; n <= 48; n++) {
    const bytes = crypto.getRandomValues(new Uint8Array(n));
    const enc = toB64url(bytes);
    assert.equal(enc.includes('='), false, 'la codifica non deve emettere padding');
    assert.deepEqual(fromB64url(enc), bytes, 'fallimento con ' + n + ' byte');
    classi.add(enc.length % 4);
  }
  assert.ok(classi.size >= 3, 'coperte le classi di lunghezza: ' + [...classi].join(','));
});

await check('base64url: rifiuta caratteri fuori alfabeto (niente HTML/padding sporco)', async () => {
  assert.throws(() => fromB64url('aGVsbG8='), /base64url non valida/);
  assert.throws(() => fromB64url('<script>'), /base64url non valida/);
  assert.throws(() => fromB64url('a b'), /base64url non valida/);
});

await check('concat funziona', async () => {
  const a = new Uint8Array([1, 2]), b = new Uint8Array([3]);
  assert.deepEqual(concat(a, b), new Uint8Array([1, 2, 3]));
});

await check('confronto a tempo costante', async () => {
  assert.equal(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2])), true);
  assert.equal(constantTimeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3])), false);
});

await check('safety number simmetrica (stesso valore per entrambi)', async () => {
  const a = 'aa'.repeat(32), b = 'bb'.repeat(32);
  const s1 = await safetyNumber(a, b);
  const s2 = await safetyNumber(b, a);
  assert.equal(s1, s2);
  assert.match(s1, /^\d{5}( \d{5}){11}$/);
});

/* ---------- hkdf (RFC 5869 caso di test 1) ---------- */

await check('HKDF vettore RFC 5869', async () => {
  const ikm = fromHex('0b'.repeat(22));
  const salt = fromHex('000102030405060708090a0b0c');
  const info = fromHex('f0f1f2f3f4f5f6f7f8f9');
  const okm = await hkdf(ikm, salt, info, 42);
  assert.equal(
    toHex(okm),
    '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865');
});

/* ---------- handshake & sessione ---------- */

// identità finte ma realistiche (ECDSA P-256 vero)
async function makeFakeIdentity(name) {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const ecdh = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const ecdsaPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const ecdhPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', ecdh.publicKey));
  const fp = toHex(await sha256(concat(ecdsaPubRaw, ecdhPubRaw)));
  return {
    alias: name, fingerprint: fp,
    ecdsaPubRaw, ecdhPubRaw,
    ecdsaPriv: pair.privateKey, ecdhPriv: ecdh.privateKey,
  };
}

const alice = await makeFakeIdentity('alice');
const bob = await makeFakeIdentity('bob');

await check('handshake rifiuta firme sbagliate', async () => {
  const hsA = await makeHandshake(alice);
  const hsB = await makeHandshake(bob);
  // bob verifica con la chiave DI ALICE... ma su un payload manomesso
  const evil = { ...hsA, ephPub: hsA.ephPub.slice(0, -2) + 'ff' };
  await assert.rejects(
    () => finishHandshake(bob, hsB, evil, alice.ecdsaPubRaw, alice.fingerprint, false),
    /firma handshake/);
});

await check('sessione E2E: cifratura e decifratura reciproche', async () => {
  const hsA = await makeHandshake(alice);
  const hsB = await makeHandshake(bob);

  const sA = await finishHandshake(alice, hsA,
    { ecdhPub: hsB.ecdhPub, ephPub: hsB.ephPub, sig: hsB.sig },
    bob.ecdsaPubRaw, bob.fingerprint, true);
  const sB = await finishHandshake(bob, hsB,
    { ecdhPub: hsA.ecdhPub, ephPub: hsA.ephPub, sig: hsA.sig },
    alice.ecdsaPubRaw, alice.fingerprint, false);

  // A -> B
  const f1 = await encryptMessage(sA, 'ciao bob');
  const p1 = await decryptMessage(sB, f1);
  assert.equal(p1, 'ciao bob');

  // B -> A
  const f2 = await encryptMessage(sB, 'ciao alice');
  const p2 = await decryptMessage(sA, f2);
  assert.equal(p2, 'ciao alice');

  // frame diversi -> ciphertext diversi (nonce e chiavi diversi)
  const f3 = await encryptMessage(sA, 'ciao bob');
  assert.notDeepEqual(f1.ct, f3.ct);
});

await check('ratchet: stesso messaggio non riusa la chiave (forward secrecy)', async () => {
  const hsA = await makeHandshake(alice);
  const hsB = await makeHandshake(bob);
  const sA = await finishHandshake(alice, hsA,
    { ecdhPub: hsB.ecdhPub, ephPub: hsB.ephPub, sig: hsB.sig },
    bob.ecdsaPubRaw, bob.fingerprint, true);
  const sB = await finishHandshake(bob, hsB,
    { ecdhPub: hsA.ecdhPub, ephPub: hsA.ephPub, sig: hsA.sig },
    alice.ecdsaPubRaw, alice.fingerprint, false);

  const f1 = await encryptMessage(sA, 'stesso testo');
  const f2 = await encryptMessage(sA, 'stesso testo');
  assert.notDeepEqual(f1, f2);

  // out-of-order: f2 arriva prima di f1
  assert.equal(await decryptMessage(sB, f2), 'stesso testo');
  assert.equal(await decryptMessage(sB, f1), 'stesso testo');
});

await check('rifiuta ciphertext manomesso (GCM auth)', async () => {
  const hsA = await makeHandshake(alice);
  const hsB = await makeHandshake(bob);
  const sA = await finishHandshake(alice, hsA,
    { ecdhPub: hsB.ecdhPub, ephPub: hsB.ephPub, sig: hsB.sig },
    bob.ecdsaPubRaw, bob.fingerprint, true);
  const sB = await finishHandshake(bob, hsB,
    { ecdhPub: hsA.ecdhPub, ephPub: hsA.ephPub, sig: hsA.sig },
    alice.ecdsaPubRaw, alice.fingerprint, false);

  const f = await encryptMessage(sA, 'segreto');
  f.ct[0] ^= 1; // flip di un bit
  await assert.rejects(() => decryptMessage(sB, f));
});

await check('rifiuta replay di un messaggio già decifrato', async () => {
  const hsA = await makeHandshake(alice);
  const hsB = await makeHandshake(bob);
  const sA = await finishHandshake(alice, hsA,
    { ecdhPub: hsB.ecdhPub, ephPub: hsB.ephPub, sig: hsB.sig },
    bob.ecdsaPubRaw, bob.fingerprint, true);
  const sB = await finishHandshake(bob, hsB,
    { ecdhPub: hsA.ecdhPub, ephPub: hsA.ephPub, sig: hsA.sig },
    alice.ecdsaPubRaw, alice.fingerprint, false);

  const f = await encryptMessage(sA, 'una volta sola');
  assert.equal(await decryptMessage(sB, f), 'una volta sola');
  await assert.rejects(() => decryptMessage(sB, f)); // replay
});

async function pair() {
  const hsA = await makeHandshake(alice);
  const hsB = await makeHandshake(bob);
  const sA = await finishHandshake(alice, hsA,
    { ecdhPub: hsB.ecdhPub, ephPub: hsB.ephPub, sig: hsB.sig },
    bob.ecdsaPubRaw, bob.fingerprint, true);
  const sB = await finishHandshake(bob, hsB,
    { ecdhPub: hsA.ecdhPub, ephPub: hsA.ephPub, sig: hsA.sig },
    alice.ecdsaPubRaw, alice.fingerprint, false);
  return { sA, sB };
}

await check('cifrature concorrenti: mai due frame con lo stesso counter (niente riuso nonce)', async () => {
  const { sA, sB } = await pair();
  const frames = await Promise.all(['uno', 'due', 'tre', 'quattro'].map((t) => encryptMessage(sA, t)));
  assert.deepEqual(frames.map((f) => f.n), [0, 1, 2, 3]);
  // e il ricevente le decifra tutte (catena coerente)
  const out = await Promise.all(frames.map((f) => decryptMessage(sB, f)));
  assert.deepEqual(out, ['uno', 'due', 'tre', 'quattro']);
});

await check('decifrature concorrenti: la catena non si desincronizza', async () => {
  const { sA, sB } = await pair();
  const frames = [];
  for (let i = 0; i < 5; i++) frames.push(await encryptMessage(sA, 'm' + i));
  const out = await Promise.all(frames.map((f) => decryptMessage(sB, f)));
  assert.deepEqual(out, ['m0', 'm1', 'm2', 'm3', 'm4']);
  assert.equal(await decryptMessage(sB, await encryptMessage(sA, 'dopo')), 'dopo');
});

await check('frame falsificato con counter avanti NON rompe la sessione', async () => {
  const { sA, sB } = await pair();
  await assert.rejects(() => decryptMessage(sB, { n: 50, ct: new Uint8Array(40) }));
  assert.equal(sB.recv.counter, 0, 'lo stato non deve avanzare su un frame non autentico');
  assert.equal(sB.skipped.size, 0);
  assert.equal(await decryptMessage(sB, await encryptMessage(sA, 'legittimo')), 'legittimo');
});

await check('counter assurdi rifiutati subito (Infinity, 1e9, frazioni, oltre la finestra)', async () => {
  const { sB } = await pair();
  for (const n of [Infinity, 1e9, 0.5, -1, NaN, '1', 101]) {
    await assert.rejects(() => decryptMessage(sB, { n, ct: new Uint8Array(40) }), /counter non valido/);
  }
  await assert.rejects(() => decryptMessage(sB, { n: 0, ct: 'x' }), /frame non valido/);
  assert.equal(sB.recv.counter, 0);
});

await check('pruneSkipped limita la buffer', async () => {
  const s = { skipped: new Map() };
  for (let i = 0; i < 150; i++) s.skipped.set(i, new Uint8Array(32));
  pruneSkipped(s);
  assert.ok(s.skipped.size <= 100);
});

await check('Double Ratchet: ruota chiave DH ad ogni turno (PCS)', async () => {
  const hsA = await makeHandshake(alice);
  const hsB = await makeHandshake(bob);
  const sA = await finishHandshake(alice, hsA,
    { ecdhPub: hsB.ecdhPub, ephPub: hsB.ephPub, sig: hsB.sig },
    bob.ecdsaPubRaw, bob.fingerprint, true);
  const sB = await finishHandshake(bob, hsB,
    { ecdhPub: hsA.ecdhPub, ephPub: hsA.ephPub, sig: hsA.sig },
    alice.ecdsaPubRaw, alice.fingerprint, false);

  const f1 = await encryptMessage(sA, 'turno 1');
  assert.equal(await decryptMessage(sB, f1), 'turno 1');

  const f2 = await encryptMessage(sB, 'risposta B');
  assert.notEqual(f2.dh, hsB.ephPub, 'il responder deve ruotare subito la chiave DH');
  assert.equal(await decryptMessage(sA, f2), 'risposta B');

  const f3 = await encryptMessage(sA, 'risposta A');
  assert.notEqual(f3.dh, hsA.ephPub, 'l initiator deve ruotare la chiave DH al turno successivo');
  assert.equal(await decryptMessage(sB, f3), 'risposta A');
});

await check('padding 256 byte: lunghezze diverse producono ciphertext identico', async () => {
  const { sA, sB } = await pair();
  const fShort = await encryptMessage(sA, 'ok');
  const fMed = await encryptMessage(sA, 'x'.repeat(200));
  assert.equal(fShort.ct.length, fMed.ct.length);
  assert.equal(fShort.ct.length, 256 + 16);
  assert.equal(await decryptMessage(sB, fShort), 'ok');
  assert.equal(await decryptMessage(sB, fMed), 'x'.repeat(200));
});

await check('anti-reflection e binding interno: rifiuta propria impronta e impronte false', async () => {
  const hsA = await makeHandshake(alice);
  const hsB = await makeHandshake(bob);
  await assert.rejects(
    () => finishHandshake(alice, hsA,
      { ecdhPub: hsA.ecdhPub, ephPub: hsA.ephPub, sig: hsA.sig },
      alice.ecdsaPubRaw, alice.fingerprint, true),
    /reflection/);
  await assert.rejects(
    () => finishHandshake(alice, hsA,
      { ecdhPub: hsB.ecdhPub, ephPub: hsB.ephPub, sig: hsB.sig },
      bob.ecdsaPubRaw, '0'.repeat(64), true),
    /non coerente/);
});

await check('anti CPU-DoS: blocca sessione dopo 5 frame manomessi e destroySession azzera', async () => {
  const { sA, sB } = await pair();
  const f = await encryptMessage(sA, 'test');
  for (let i = 0; i < 5; i++) {
    const bad = { ...f, ct: new Uint8Array(f.ct) };
    bad.ct[0] ^= 0xff;
    await assert.rejects(() => decryptMessage(sB, bad), /decifratura fallita/);
  }
  await assert.rejects(() => decryptMessage(sB, f), /troppi frame manomessi/);
  destroySession(sA);
  await assert.rejects(() => encryptMessage(sA, 'dopo'), /sessione chiusa/);
});

await check('chiave saltata: un frame falso non la azzera né permette di falsificare messaggi', async () => {
  const mk = async () => {
    const s = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const d = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const ecdsaPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', s.publicKey));
    const ecdhPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', d.publicKey));
    return { ecdsaPriv: s.privateKey, ecdhPriv: d.privateKey, ecdsaPubRaw, ecdhPubRaw,
      fingerprint: toHex(await sha256(concat(ecdsaPubRaw, ecdhPubRaw))) };
  };
  const [a, b] = [await mk(), await mk()];
  const [ha, hb] = [await makeHandshake(a), await makeHandshake(b)];
  const sA = await finishHandshake(a, ha, hb, b.ecdsaPubRaw, b.fingerprint, true);
  const sB = await finishHandshake(b, hb, ha, a.ecdsaPubRaw, a.fingerprint, false);
  const f0 = await encryptMessage(sA, 'in ritardo');
  assert.equal(await decryptMessage(sB, await encryptMessage(sA, 'primo')), 'primo');
  await assert.rejects(() => decryptMessage(sB, { ...f0, ct: new Uint8Array(f0.ct.length) }), /decifratura fallita/);
  // frame cifrato con la chiave di soli zeri: nessun segreto della sessione
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setUint32(8, f0.n);
  const padded = new Uint8Array(256);
  padded.set([0, 0, 0, 5, ...new TextEncoder().encode('FALSO')]);
  const zero = await crypto.subtle.importKey('raw', new Uint8Array(32), 'AES-GCM', false, ['encrypt']);
  const additionalData = concat(new TextEncoder().encode(a.fingerprint), fromHex(f0.dh));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, zero, padded));
  await assert.rejects(() => decryptMessage(sB, { ...f0, ct }), /decifratura fallita/);
  // il messaggio vero, arrivato tardi, si legge ancora (una volta sola)
  assert.equal(await decryptMessage(sB, f0), 'in ritardo');
  await assert.rejects(() => decryptMessage(sB, f0), /chiave non disponibile/);
});

console.log(`\n${passed} test passati, ${failed} falliti`);
process.exit(failed ? 1 : 0);
