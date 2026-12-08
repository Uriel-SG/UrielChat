/**
 * UrielChat — identità del dispositivo.
 *
 * Ogni dispositivo genera AL PRIMO AVVIO una coppia di chiavi ECDSA P-256
 * (firma) + un segreto ECDH P-256 (scambio). Le chiavi private sono
 * non-estrattibili: il JS può firmare/derivare ma non leggerle.
 *
 * Persistenza: la chiave privata non-estrattibile NON può essere salvata in
 * localStorage come bytes; la salvo in IndexedDB come CryptoKey strutturata
 * (supportato da tutti i browser moderni). Il wipe cancella davvero.
 */

import { concat, enc, toHex, sha256 } from './util.js';
import { dbGet, dbPut, dbDelete } from '../store/db.js';

const STORE = 'identity';
const MAX_ALIAS_BYTES = 64;

/**
 * Normalizza e valida l'alias in byte UTF-8 (max 64) rimuovendo caratteri di
 * controllo e direzione (BiDi) prima che vengano salvati o trasmessi.
 */
export function sanitizeAlias(raw) {
  const clean = String(raw ?? '')
    .replace(/[\p{Cc}\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu, '')
    .trim();
  if (!clean) throw new Error('alias non valido');
  if (enc.encode(clean).length > MAX_ALIAS_BYTES) {
    throw new Error('alias troppo lungo (max 64 byte UTF-8)');
  }
  return clean;
}

/**
 * Crea una nuova identità. sovrascrive qualsiasi identità precedente.
 */
export async function createIdentity(alias) {
  const cleanAlias = sanitizeAlias(alias);
  const ecdsaPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const ecdhPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);

  const ecdsaPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', ecdsaPair.publicKey));
  const ecdhPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', ecdhPair.publicKey));

  // impronta = SHA-256 delle due chiavi pubbliche (firma + scambio)
  const fpBytes = await sha256(concat(ecdsaPubRaw, ecdhPubRaw));
  const fingerprint = toHex(fpBytes);

  const identity = {
    alias: cleanAlias,
    fingerprint,
    ecdsaPubRaw,
    ecdhPubRaw,
    ecdsaPriv: ecdsaPair.privateKey,
    ecdhPriv: ecdhPair.privateKey,
    createdAt: Date.now(),
  };
  await dbPut(STORE, identity, 'me');
  return identity;
}

/** Carica l'identità esistente, o null se mai creata */
export async function loadIdentity() {
  return (await dbGet(STORE, 'me')) || null;
}

/** Distrugge l'identità (wipe) */
export async function destroyIdentity() {
  await dbDelete(STORE, 'me');
}

/**
 * Esporta le chiavi private in formato JWK per il backup cifrato (solo se
 * l'identità è stata creata con chiavi esportabili; ritorna null per profili legacy).
 */
export async function exportIdentityKeys(identity) {
  if (!identity?.ecdsaPriv?.extractable || !identity?.ecdhPriv?.extractable) return null;
  const ecdsaJwk = await crypto.subtle.exportKey('jwk', identity.ecdsaPriv);
  const ecdhJwk = await crypto.subtle.exportKey('jwk', identity.ecdhPriv);
  return { ecdsaJwk, ecdhJwk, createdAt: identity.createdAt || Date.now() };
}

/**
 * Ripristina un'identità completa da JWK esportati in un backup cifrato.
 */
export async function importIdentityKeys({ alias, ecdsaJwk, ecdhJwk, createdAt }) {
  const cleanAlias = sanitizeAlias(alias);
  if (!ecdsaJwk?.d || !ecdsaJwk?.x || !ecdsaJwk?.y || !ecdhJwk?.d || !ecdhJwk?.x || !ecdhJwk?.y) {
    throw new Error('chiavi di identità non valide nel backup');
  }
  const ecdsaPriv = await crypto.subtle.importKey(
    'jwk', ecdsaJwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  const ecdsaPubJwk = { kty: ecdsaJwk.kty, crv: ecdsaJwk.crv, x: ecdsaJwk.x, y: ecdsaJwk.y, ext: true };
  const ecdsaPub = await crypto.subtle.importKey(
    'jwk', ecdsaPubJwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);

  const ecdhPriv = await crypto.subtle.importKey(
    'jwk', ecdhJwk, { name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const ecdhPubJwk = { kty: ecdhJwk.kty, crv: ecdhJwk.crv, x: ecdhJwk.x, y: ecdhJwk.y, ext: true };
  const ecdhPub = await crypto.subtle.importKey(
    'jwk', ecdhPubJwk, { name: 'ECDH', namedCurve: 'P-256' }, true, []);

  const ecdsaPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', ecdsaPub));
  const ecdhPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', ecdhPub));
  const fpBytes = await sha256(concat(ecdsaPubRaw, ecdhPubRaw));
  const fingerprint = toHex(fpBytes);

  const identity = {
    alias: cleanAlias,
    fingerprint,
    ecdsaPubRaw,
    ecdhPubRaw,
    ecdsaPriv,
    ecdhPriv,
    createdAt: Number.isFinite(createdAt) ? createdAt : Date.now(),
  };
  await dbPut(STORE, identity, 'me');
  return identity;
}

/**
 * Firma un messaggio con la chiave di identità (per autenticare
 * l'handshake: il peer sa che l'offerta viene davvero dal dispositivo).
 */
export async function signPayload(identity, payloadBytes) {
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    identity.ecdsaPriv,
    payloadBytes);
  return new Uint8Array(sig);
}

/** Verifica la firma del peer con la sua chiave pubblica raw */
export async function verifyPeerPayload(ecdsaPubRaw, payloadBytes, sigBytes) {
  const key = await crypto.subtle.importKey(
    'raw', ecdsaPubRaw, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' }, key, sigBytes, payloadBytes);
}
