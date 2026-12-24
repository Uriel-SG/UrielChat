/**
 * UrielChat — sessione E2E (Double Ratchet).
 *
 * Modello:
 *  1. HANDSHAKE: scambio ECDH P-256 autenticato con firme ECDSA (transcript UC3)
 *  2. DERIVAZIONE: HKDF-SHA256 su 4 segreti ECDH ordinati per ruolo + impronte
 *     ordinate (lega la sessione alle identità, blocca unknown key-share e reflection).
 *  3. DOUBLE RATCHET: passo DH effimero (P-256) ad ogni turno di risposta per
 *     Post-Compromise Security + ratchet simmetrico HMAC per forward secrecy
 *     per messaggio.
 *  4. AES-256-GCM con padding a blocchi fissi da 256 byte (anti traffic analysis),
 *     nonce a 96 bit, AD = impronta del mittente || chiave DH corrente,
 *     zeroization esplicita delle chiavi effimere in heap JS.
 */

import { concat, toHex, fromHex, sha256 } from './util.js';

const CHAIN_LABEL = 'urielchat-chain-v1';
const DR_INFO = 'urielchat-dr-v1';
const MAX_SKIPPED = 100;
const SKIPPED_TTL_MS = 10 * 60 * 1000;
const MAX_BAD_FRAMES = 5;
const PAD_BLOCK = 256;

function text(s) { return new TextEncoder().encode(s); }

function zeroize(u8) {
  if (u8 instanceof Uint8Array) u8.fill(0);
}

async function hmac(keyBytes, data) {
  const k = await crypto.subtle.importKey(
    'raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

/** HKDF-SHA256 (extract-then-expand) */
export async function hkdf(ikm, salt, info, length = 32) {
  const key = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8);
  return new Uint8Array(bits);
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Accetta sia la forma esadecimale sia i byte grezzi (UC2/UC3).
 */
function asBytes(value, expectedLen, name) {
  if (value instanceof Uint8Array) {
    if (value.length !== expectedLen) throw new Error(name + ' di lunghezza errata');
    return value;
  }
  if (typeof value === 'string' && /^[0-9a-f]+$/i.test(value) && value.length === expectedLen * 2) {
    return hexToBytes(value.toLowerCase());
  }
  throw new Error(name + ' non valido');
}

/* ---------- transcript UC3 & verifica firma ---------- */

/**
 * Dati canonici firmati dal codice UC3: lega la firma ECDSA a tipo (I/A),
 * chiavi, fingerprint DTLS, timestamp, alias e hash dell'SDP compatto.
 */
export function uc3SignedData({ kind, ecdhPub, ephPub, pk, dtlsFpBytes, tsBytes, aliasBytes, compactSdpHash }) {
  return concat(
    text('urielchat-uc3:' + kind + ':'),
    ecdhPub, ephPub, pk, dtlsFpBytes, tsBytes,
    Uint8Array.of(aliasBytes.length), aliasBytes,
    compactSdpHash,
  );
}

/** Verifica la firma ECDSA di un payload decodificato (UC3 o legacy). Non lancia. */
export async function verifyHandshakeSig(payload) {
  try {
    const pk = asBytes(payload?.pk, 65, 'pk');
    const sig = asBytes(payload?.sig, 64, 'sig');
    if (pk[0] !== 0x04) return false;
    const data = payload.signedData instanceof Uint8Array
      ? payload.signedData
      : concat(text(CHAIN_LABEL), asBytes(payload.ecdhPub, 65, 'ecdhPub'), asBytes(payload.ephPub, 65, 'ephPub'));
    const key = await crypto.subtle.importKey(
      'raw', pk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, data);
  } catch {
    return false;
  }
}

/* ---------- handshake ---------- */

export async function makeHandshake(identity) {
  const eph = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const ephPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));

  const signed = concat(text(CHAIN_LABEL), identity.ecdhPubRaw, ephPubRaw);
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, identity.ecdsaPriv, signed));

  return {
    ecdhPub: toHex(identity.ecdhPubRaw),
    ephPub: toHex(ephPubRaw),
    sig: toHex(sig),
    ecdhPubRaw: identity.ecdhPubRaw,
    ephPubRaw: ephPubRaw,
    sigRaw: sig,
    ephPriv: eph.privateKey,
  };
}

/* ---------- completamento sessione ---------- */

export async function finishHandshake(identity, myHs, peerHs, peerEcdsaPubRaw, peerFingerprint, iAmInitiator) {
  const peerFp = String(peerFingerprint || '').toLowerCase();
  if (String(identity.fingerprint || '').toLowerCase() === peerFp) {
    throw new Error('impronta peer identica alla propria (reflection)');
  }
  const peerEcdhRaw = asBytes(peerHs.ecdhPub, 65, 'ecdhPub del peer');
  const peerEphRaw = asBytes(peerHs.ephPub, 65, 'ephPub del peer');
  const computedFp = toHex(await sha256(concat(peerEcdsaPubRaw, peerEcdhRaw)));
  if (computedFp !== peerFp) {
    throw new Error('impronta peer non coerente con le chiavi');
  }

  const peerKey = await crypto.subtle.importKey(
    'raw', peerEcdsaPubRaw, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const signedBytes = peerHs.signedData instanceof Uint8Array
    ? peerHs.signedData
    : concat(text(CHAIN_LABEL), peerEcdhRaw, peerEphRaw);
  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' }, peerKey,
    asBytes(peerHs.sig, 64, 'firma del peer'), signedBytes);
  if (!ok) throw new Error('firma handshake del peer non valida');

  const peerEcdhKey = await crypto.subtle.importKey(
    'raw', peerEcdhRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const peerEphKey = await crypto.subtle.importKey(
    'raw', peerEphRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);

  // 4 segreti ECDH ordinati deterministicamente per ruolo (initiator vs responder)
  const dh = async (priv, pub) =>
    new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'ECDH', public: pub }, priv, 256));
  const secrets = iAmInitiator
    ? [
      await dh(identity.ecdhPriv, peerEcdhKey),
      await dh(identity.ecdhPriv, peerEphKey),
      await dh(myHs.ephPriv, peerEcdhKey),
      await dh(myHs.ephPriv, peerEphKey),
    ]
    : [
      await dh(identity.ecdhPriv, peerEcdhKey),
      await dh(myHs.ephPriv, peerEcdhKey),
      await dh(identity.ecdhPriv, peerEphKey),
      await dh(myHs.ephPriv, peerEphKey),
    ];
  const ikm = concat(...secrets);
  for (const s of secrets) zeroize(s);

  const fpsSorted = [String(identity.fingerprint).toLowerCase(), peerFp].sort();
  const salt = await sha256(text('urielchat-bind-v1:' + fpsSorted.join(':')));

  const root = await hkdf(ikm, salt, text(CHAIN_LABEL), 32);
  zeroize(ikm);
  const myLabel = iAmInitiator ? 'chain-A' : 'chain-B';
  const peerLabel = iAmInitiator ? 'chain-B' : 'chain-A';

  const myEphRaw = myHs.ephPubRaw instanceof Uint8Array ? myHs.ephPubRaw : fromHex(myHs.ephPub);

  return {
    myFingerprint: String(identity.fingerprint).toLowerCase(),
    peerFingerprint: peerFp,
    isInitiator: Boolean(iAmInitiator),
    pqState: 'pending',
    pqPendingDk: null,
    pqRequested: false,
    rootKey: root,
    dhSelf: { priv: myHs.ephPriv, pubRaw: myEphRaw },
    dhRemoteRaw: peerEphRaw,
    dhRemoteKey: peerEphKey,
    dhNeedsRatchet: !iAmInitiator,
    prevSendCount: 0,
    badFrames: 0,
    destroyed: false,
    send: { key: await hkdf(root, salt, text(myLabel), 32), counter: 0 },
    recv: { key: await hkdf(root, salt, text(peerLabel), 32), counter: 0 },
    skipped: new Map(),
  };
}

/* ---------- Double Ratchet, padding & zeroization ---------- */

async function deriveStep(chainKey) {
  return {
    msgKey: await hmac(chainKey, text('msg')),
    nextKey: await hmac(chainKey, text('step')),
  };
}

async function kdfRk(rootKey, dhOut) {
  const out = await hkdf(dhOut, rootKey, text(DR_INFO), 64);
  return { rootKey: out.slice(0, 32), chainKey: out.slice(32, 64) };
}

function padPlaintext(bytes) {
  const total = Math.max(PAD_BLOCK, Math.ceil((4 + bytes.length) / PAD_BLOCK) * PAD_BLOCK);
  const out = new Uint8Array(total);
  new DataView(out.buffer).setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

function unpadPlaintext(padded) {
  if (padded.length < PAD_BLOCK || padded.length % PAD_BLOCK !== 0) {
    throw new Error('padding non valido');
  }
  const len = new DataView(padded.buffer, padded.byteOffset, 4).getUint32(0, false);
  if (4 + len > padded.length) throw new Error('lunghezza padding non valida');
  for (let i = 4 + len; i < padded.length; i++) {
    if (padded[i] !== 0) throw new Error('padding corrotto');
  }
  return padded.subarray(4, 4 + len);
}

function withLock(session, op) {
  const prev = session.lock || Promise.resolve();
  const run = prev.then(op, op);
  session.lock = run.catch(() => {});
  return run;
}

function nonceFor(n) {
  const iv = new Uint8Array(12);
  new DataView(iv.buffer).setUint32(8, n);
  return iv;
}

/** Azzera tutte le chiavi simmetriche e PQ in memoria alla chiusura della chat. */
export function destroySession(session) {
  if (!session) return;
  session.destroyed = true;
  zeroize(session.rootKey);
  zeroize(session.pqPendingDk);
  session.pqPendingDk = null;
  zeroize(session.send?.key);
  zeroize(session.recv?.key);
  if (session.skipped) {
    for (const v of session.skipped.values()) zeroize(v instanceof Uint8Array ? v : v?.key);
    session.skipped.clear();
  }
}

/**
 * L'initiator ha chiesto l'upgrade PQ (pq-init in partenza): conserva la chiave
 * di decapsulamento e sospende il proprio passo DH fino al mix del segreto.
 */
export function beginPqUpgrade(session, dk) {
  session.pqPendingDk = dk;
  session.pqRequested = true;
}

/**
 * Inietta il segreto condiviso ML-KEM-768 nella rootKey del Double Ratchet (ibrido PQ).
 * Eseguito sotto lock della sessione; azzera la vecchia rootKey e ss.
 */
export function mixPqSecret(session, ss) {
  return withLock(session, async () => {
    if (!session || session.destroyed) throw new Error('sessione chiusa');
    if (session.pqState !== 'pending') throw new Error('handshake PQ già completato');
    if (!(ss instanceof Uint8Array) || ss.length !== 32) {
      throw new Error('segreto PQ non valido');
    }
    const newRoot = await hkdf(ss, session.rootKey, text('urielchat-pq-mlkem768-v1'), 32);
    zeroize(session.rootKey);
    zeroize(ss);
    session.rootKey = newRoot;
    session.pqState = 'active';
  });
}

export function encryptMessage(session, plaintext) {
  return withLock(session, async () => {
    if (session.destroyed) throw new Error('sessione chiusa');
    // Upgrade PQ in corso: il peer mescola il segreto nella rootKey appena spedita
    // pq-resp. Un nostro passo DH fatto PRIMA di averlo ricevuto (es. un ack
    // automatico) partirebbe dalla radice vecchia e le chiavi divergerebbero per
    // sempre. Si resta quindi sulla catena corrente (frame validi anche per le
    // versioni precedenti) e il passo DH avviene al primo invio dopo il mix.
    const waitingPq = session.pqRequested && session.pqState === 'pending';
    if (session.dhNeedsRatchet && !waitingPq) {
      const nextPair = await crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
      const nextPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', nextPair.publicKey));
      const dhOut = new Uint8Array(await crypto.subtle.deriveBits(
        { name: 'ECDH', public: session.dhRemoteKey }, nextPair.privateKey, 256));
      const next = await kdfRk(session.rootKey, dhOut);
      zeroize(dhOut);
      zeroize(session.rootKey);
      zeroize(session.send.key);
      session.rootKey = next.rootKey;
      session.prevSendCount = session.send.counter;
      session.send = { key: next.chainKey, counter: 0 };
      session.dhSelf = { priv: nextPair.privateKey, pubRaw: nextPubRaw };
      session.dhNeedsRatchet = false;
    }

    const n = session.send.counter;
    if (n >= 0xffffffff) throw new Error('sessione esaurita: riconnettiti');
    const oldChain = session.send.key;
    const { msgKey, nextKey } = await deriveStep(oldChain);
    session.send.key = nextKey;
    session.send.counter = n + 1;
    zeroize(oldChain);

    const dhHex = toHex(session.dhSelf.pubRaw);
    const ad = concat(text(session.myFingerprint), session.dhSelf.pubRaw);
    try {
      const key = await crypto.subtle.importKey('raw', msgKey, 'AES-GCM', false, ['encrypt']);
      const ct = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: nonceFor(n), additionalData: ad },
        key, padPlaintext(text(plaintext))));
      return { n, ct, dh: dhHex, pn: session.prevSendCount };
    } finally {
      zeroize(msgKey);
    }
  });
}

export function decryptMessage(session, frame) {
  return withLock(session, async () => {
    if (session.destroyed) throw new Error('sessione chiusa');
    if (session.badFrames >= MAX_BAD_FRAMES) {
      throw new Error('troppi frame manomessi: sessione interrotta');
    }
    const { n, ct, dh, pn } = frame || {};
    if (!Number.isSafeInteger(n) || n < 0 || n > 0xffffffff) {
      throw new Error('counter non valido');
    }
    if (!(ct instanceof Uint8Array) || ct.length < 16) throw new Error('frame non valido');

    const recv = session.recv;
    const remoteHex = toHex(session.dhRemoteRaw);
    const frameDh = typeof dh === 'string' ? dh.toLowerCase() : null;
    if (frameDh !== null && !/^[0-9a-f]{130}$/.test(frameDh)) {
      throw new Error('chiave DH non valida');
    }
    const skipId = (frameDh || remoteHex) + ':' + n;

    let msgKey = null;
    let nextChain = null;
    let nextRoot = null;
    let nextRemoteRaw = null;
    let nextRemoteKey = null;
    const newSkipped = [];
    let usedSkippedKey = null;

    const cached = session.skipped.get(skipId) || (!frameDh ? session.skipped.get(n) : null);
    if (cached) {
      // COPIA: se la decifratura fallisce msgKey viene azzerata, e la chiave in
      // mappa deve restare intatta. Con lo stesso buffer, un frame falso la
      // riduceva a 32 zeri: il successivo, cifrato con zeri, risultava autentico.
      msgKey = (cached instanceof Uint8Array ? cached : cached.key).slice();
      usedSkippedKey = session.skipped.has(skipId) ? skipId : n;
    } else if (frameDh && frameDh !== remoteHex) {
      const prevCount = pn ?? recv.counter;
      if (!Number.isSafeInteger(prevCount) || prevCount < recv.counter
          || prevCount - recv.counter > MAX_SKIPPED || n > MAX_SKIPPED) {
        throw new Error('counter non valido');
      }
      let oldKey = recv.key;
      for (let i = recv.counter; i < prevCount; i++) {
        const step = await deriveStep(oldKey);
        newSkipped.push([remoteHex + ':' + i, step.msgKey]);
        if (oldKey !== recv.key) zeroize(oldKey);
        oldKey = step.nextKey;
      }
      if (oldKey !== recv.key) zeroize(oldKey);

      nextRemoteRaw = fromHex(frameDh);
      if (nextRemoteRaw[0] !== 0x04) throw new Error('chiave DH non valida');
      nextRemoteKey = await crypto.subtle.importKey(
        'raw', nextRemoteRaw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      const dhOut = new Uint8Array(await crypto.subtle.deriveBits(
        { name: 'ECDH', public: nextRemoteKey }, session.dhSelf.priv, 256));
      const rk = await kdfRk(session.rootKey, dhOut);
      zeroize(dhOut);
      nextRoot = rk.rootKey;

      let key = rk.chainKey;
      for (let i = 0; i <= n; i++) {
        const step = await deriveStep(key);
        if (i === n) msgKey = step.msgKey;
        else newSkipped.push([frameDh + ':' + i, step.msgKey]);
        zeroize(key);
        key = step.nextKey;
      }
      nextChain = { key, counter: n + 1 };
    } else {
      if (n < recv.counter - MAX_SKIPPED || n - recv.counter > MAX_SKIPPED) {
        throw new Error('counter non valido');
      }
      if (n < recv.counter) {
        throw new Error('chiave non disponibile per il messaggio ' + n);
      }
      let key = recv.key;
      for (let i = recv.counter; i <= n; i++) {
        const step = await deriveStep(key);
        if (i === n) msgKey = step.msgKey;
        else newSkipped.push([(frameDh || remoteHex) + ':' + i, step.msgKey]);
        if (key !== recv.key) zeroize(key);
        key = step.nextKey;
      }
      nextChain = { key, counter: n + 1 };
    }

    const dhBytesForAd = nextRemoteRaw || (frameDh ? fromHex(frameDh) : null);
    const ad = dhBytesForAd
      ? concat(text(session.peerFingerprint), dhBytesForAd)
      : text(session.peerFingerprint);

    let pt;
    try {
      const key = await crypto.subtle.importKey('raw', msgKey, 'AES-GCM', false, ['decrypt']);
      pt = new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: nonceFor(n), additionalData: ad }, key, ct));
    } catch {
      zeroize(msgKey);
      if (nextRoot) zeroize(nextRoot);
      if (nextChain) zeroize(nextChain.key);
      for (const [, mk] of newSkipped) zeroize(mk);
      session.badFrames++;
      throw new Error('decifratura fallita');
    }

    zeroize(msgKey);
    session.badFrames = 0;
    const now = Date.now();
    if (usedSkippedKey !== null) {
      zeroize(cached instanceof Uint8Array ? cached : cached.key);
      session.skipped.delete(usedSkippedKey);
    } else {
      if (nextRoot) {
        zeroize(session.rootKey);
        session.rootKey = nextRoot;
        session.dhRemoteRaw = nextRemoteRaw;
        session.dhRemoteKey = nextRemoteKey;
        session.dhNeedsRatchet = true;
      }
      zeroize(recv.key);
      recv.key = nextChain.key;
      recv.counter = nextChain.counter;
      for (const [k, mk] of newSkipped) session.skipped.set(k, { key: mk, at: now });
    }
    pruneSkipped(session, now);
    return new TextDecoder().decode(unpadPlaintext(pt));
  });
}

/** Limita dimensione e TTL della buffer delle chiavi saltate, azzerando quelle rimosse. */
export function pruneSkipped(session, now = Date.now()) {
  for (const [k, v] of session.skipped) {
    if (v && typeof v === 'object' && !(v instanceof Uint8Array) && now - v.at > SKIPPED_TTL_MS) {
      zeroize(v.key);
      session.skipped.delete(k);
    }
  }
  if (session.skipped.size > MAX_SKIPPED) {
    const excess = session.skipped.size - MAX_SKIPPED;
    const it = session.skipped.keys();
    for (let i = 0; i < excess; i++) {
      const k = it.next().value;
      const v = session.skipped.get(k);
      zeroize(v instanceof Uint8Array ? v : v?.key);
      session.skipped.delete(k);
    }
  }
}
