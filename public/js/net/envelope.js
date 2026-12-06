/**
 * UrielChat — busta di rendezvous cifrata end-to-end (Auth-ECIES / UCB2).
 *
 * PERCHÉ: il rendezvous può passare da un broker/relay pubblico condiviso, dove
 * chiunque può iscriversi ai topic. Il codice di handshake (che contiene gli
 * indirizzi IP nel SDP) NON deve mai viaggiare in chiaro.
 *
 * COME (UCB2):
 *  - Modo autenticato (contatti salvati, flag bit0 = 1):
 *    ikm = ECDH(ephPriv, peerPub) || ECDH(myIdentityEcdhPriv, peerPub)
 *    Autentica il mittente prima dell'anti-replay: terzi estranei non possono
 *    avvelenare o evacuare il Set `seen`.
 *  - Modo anonimo (senza identità mittente, flag bit0 = 0):
 *    ikm = ECDH(ephPriv, peerPub) (solo confidenzialità verso `peerPub`:
 *    la riservatezza a lungo termine di `UCB2` anonimo dipende dalla chiave
 *    ECDH statica del destinatario finché non ruota).
 *  - K = HKDF-SHA256(ikm, salt = stanza, info = ...), cifra con AES-256-GCM.
 *
 * ANTI-REPLAY: `ts` (epoch ms) + `id` casuale 16 byte dentro il ciphertext;
 * rifiuta buste vecchie (> 5 min), future (> 60 s) o già viste.
 *
 * Formato: UCB2.<base64url( version(2) || flags(1) || ephPub(65) || iv(12) || ct )>
 */

import { toB64url, fromB64url, fromHex, toHex, concat, enc } from '../crypto/util.js';
import { hkdf } from '../crypto/session.js';

export const ENVELOPE_PREFIX = 'UCB2.';
const VERSION = 2;
const FLAG_AUTH = 1;
const LEN_EPH = 65;               // punto P-256 uncompressed
const LEN_IV = 12;
const META_LEN = 8 + 16;          // ts (float64) + id casuale
const MAX_AGE_MS = 5 * 60 * 1000;
const MAX_FUTURE_MS = 60 * 1000;
const MAX_CODE_LEN = 4096;
const MAX_ENVELOPE_LEN = 16 * 1024;
const INFO_AUTH = enc.encode('urielchat-rendezvous-v2-auth');
const INFO_ANON = enc.encode('urielchat-rendezvous-v2-anon');
const MAX_SEEN = 2000;

function roomAD(roomId) {
  return enc.encode('urielchat-envelope-v2:' + String(roomId));
}

async function importEcdhPub(raw) {
  return crypto.subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
}

/**
 * Sigilla `code` per il destinatario. Se `senderIdentity` è fornito usa il
 * modo autenticato (ECDH statico+effimero), altrimenti modo anonimo.
 */
export async function sealEnvelope(peerEcdhPubHex, roomId, code, senderIdentity = null) {
  if (typeof code !== 'string' || code.length === 0 || code.length > MAX_CODE_LEN) {
    throw new Error('codice da sigillare non valido');
  }
  const peerPub = await importEcdhPub(fromHex(String(peerEcdhPubHex)));
  const eph = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const ephPub = new Uint8Array(await crypto.subtle.exportKey('raw', eph.publicKey));
  if (ephPub.length !== LEN_EPH) throw new Error('chiave effimera anomala');

  const zEph = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerPub }, eph.privateKey, 256));
  let flags = 0;
  let ikm = zEph;
  let info = INFO_ANON;
  if (senderIdentity?.ecdhPriv) {
    const zStatic = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'ECDH', public: peerPub }, senderIdentity.ecdhPriv, 256));
    flags = FLAG_AUTH;
    ikm = concat(zEph, zStatic);
    zStatic.fill(0);
    info = INFO_AUTH;
  }
  const key = await hkdf(ikm, roomAD(roomId), info, 32);
  zEph.fill(0);
  ikm.fill(0);

  const meta = new Uint8Array(META_LEN);
  new DataView(meta.buffer).setFloat64(0, Date.now(), false);
  crypto.getRandomValues(meta.subarray(8));
  const plaintext = concat(meta, enc.encode(code));

  const iv = new Uint8Array(LEN_IV);
  crypto.getRandomValues(iv);
  const aes = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
  key.fill(0);
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: roomAD(roomId) }, aes, plaintext));

  return ENVELOPE_PREFIX + toB64url(concat(Uint8Array.of(VERSION, flags), ephPub, iv, ct));
}

/**
 * Apre una busta per me. Se `expectedPeerEcdhPubHex` è presente esige il modo
 * autenticato (`FLAG_AUTH`) derivato con la chiave ECDH del contatto atteso.
 */
export async function openEnvelope(identity, roomId, envelope, {
  seen, now = Date.now(), expectedPeerEcdhPubHex = null,
} = {}) {
  if (typeof envelope !== 'string' || !envelope.startsWith(ENVELOPE_PREFIX)) {
    throw new Error('busta non riconosciuta');
  }
  if (envelope.length > MAX_ENVELOPE_LEN) throw new Error('busta troppo grande');
  const bytes = fromB64url(envelope.slice(ENVELOPE_PREFIX.length));
  const min = 2 + LEN_EPH + LEN_IV + META_LEN + 16;
  if (bytes.length < min) throw new Error('busta troppo corta');
  if (bytes[0] !== VERSION) throw new Error('versione busta non supportata');
  const flags = bytes[1];
  if (flags & ~FLAG_AUTH) throw new Error('flag busta non supportati');
  if (expectedPeerEcdhPubHex && !(flags & FLAG_AUTH)) {
    throw new Error('busta non autenticata');
  }

  const ephPub = bytes.slice(2, 2 + LEN_EPH);
  if (ephPub[0] !== 0x04) throw new Error('chiave effimera non valida');
  const iv = bytes.slice(2 + LEN_EPH, 2 + LEN_EPH + LEN_IV);
  const ct = bytes.slice(2 + LEN_EPH + LEN_IV);

  if (!identity?.ecdhPriv) throw new Error('identità senza chiave di scambio');
  const ephKey = await importEcdhPub(ephPub);
  const zEph = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'ECDH', public: ephKey }, identity.ecdhPriv, 256));

  let ikm = zEph;
  let info = INFO_ANON;
  if (flags & FLAG_AUTH) {
    if (!expectedPeerEcdhPubHex) throw new Error('busta autenticata senza chiave mittente');
    const peerPub = await importEcdhPub(fromHex(String(expectedPeerEcdhPubHex)));
    const zStatic = new Uint8Array(await crypto.subtle.deriveBits(
      { name: 'ECDH', public: peerPub }, identity.ecdhPriv, 256));
    ikm = concat(zEph, zStatic);
    zStatic.fill(0);
    info = INFO_AUTH;
  }
  const key = await hkdf(ikm, roomAD(roomId), info, 32);
  zEph.fill(0);
  ikm.fill(0);

  const aes = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']);
  key.fill(0);
  let plaintext;
  try {
    plaintext = new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: roomAD(roomId) }, aes, ct));
  } catch {
    throw new Error('busta illeggibile (non per me o manomessa)');
  }
  if (plaintext.length <= META_LEN) throw new Error('busta malformata');

  const ts = new DataView(plaintext.buffer, plaintext.byteOffset, 8).getFloat64(0, false);
  const id = toHex(plaintext.slice(8, META_LEN));
  const code = new TextDecoder().decode(plaintext.slice(META_LEN));

  if (!Number.isFinite(ts) || (now - ts) > MAX_AGE_MS || (ts - now) > MAX_FUTURE_MS) {
    throw new Error('busta scaduta');
  }
  if (seen) {
    if (seen.has(id)) throw new Error('busta già ricevuta (replay)');
    seen.add(id);
    if (seen.size > MAX_SEEN) seen.delete(seen.values().next().value);
  }
  return { code, ts, id };
}
