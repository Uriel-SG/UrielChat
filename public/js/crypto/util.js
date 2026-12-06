/**
 * UrielChat — utility su byte.
 * Solo WebCrypto nativo: nessuna dipendenza, nessun polyfill.
 * Codifica/decodifica, confronti a tempo costante, formattazione fingerprint.
 */

export const enc = new TextEncoder();
export const dec = new TextDecoder();

/** Uint8Array -> stringa esadecimale */
export function toHex(bytes) {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

/** stringa esadecimale -> Uint8Array */
export function fromHex(hex) {
  if (hex.length % 2 !== 0 || /[^0-9a-f]/i.test(hex)) throw new Error('hex non valido');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Uint8Array -> base64url (senza padding) */
export function toB64url(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * base64url -> Uint8Array.
 * Padding esatto: atob tollera il padding MANCANTE ma non uno errato.
 */
export function fromB64url(s) {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('base64url non valida');
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + pad;
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** concatenazione ordinata di Uint8Array */
export function concat(...arrays) {
  const len = arrays.reduce((n, a) => n + a.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrays) { out.set(a, off); off += a.length; }
  return out;
}

/** confronto a tempo costante (evita timing attack sui tag GCM/hmac) */
export function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** SHA-256 -> Uint8Array(32) */
export async function sha256(data) {
  const digest = await crypto.subtle.digest('SHA-256', data);
  return new Uint8Array(digest);
}

/**
 * Fingerprint leggibile: le prime 16 cifre esadecimali raggruppate.
 * Es.: "3f9a 12bc 55e0 88d1"
 */
export function formatFingerprint(fpHex) {
  return fpHex.slice(0, 16).match(/.{4}/g).join(' ');
}

/**
 * Safety number: doppio digest SHA-256 dei due fingerprint ORDINATI,
 * campionamento a 40 bit per gruppo (bias < 10^-7) -> 60 cifre in 12 gruppi da 5.
 * Due dispositivi onesti devono vedere lo stesso numero; un MITM no.
 */
export async function safetyNumber(fpHexA, fpHexB) {
  const [x, y] = [String(fpHexA).toLowerCase(), String(fpHexB).toLowerCase()].sort();
  const h1 = await sha256(enc.encode('urielchat-safety-v2:' + x + ':' + y));
  const h2 = await sha256(concat(h1, enc.encode(':2')));
  const pool = concat(h1, h2);
  const groups = [];
  for (let i = 0; i < 12; i++) {
    const off = i * 5;
    const val = (BigInt(pool[off]) << 32n) | (BigInt(pool[off + 1]) << 24n)
      | (BigInt(pool[off + 2]) << 16n) | (BigInt(pool[off + 3]) << 8n) | BigInt(pool[off + 4]);
    groups.push((val % 100000n).toString().padStart(5, '0'));
  }
  return groups.join(' ');
}
