/**
 * UrielChat — BIP-340 Schnorr su secp256k1 minimale (zero dipendenze).
 * Usato ESCLUSIVAMENTE per firmare eventi effimeri usa-e-getta sui relay Nostr.
 */
import { concat, enc, sha256 } from './util.js';

const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const G = { x: GX, y: GY };

const mod = (a, m = P) => ((a % m) + m) % m;

function modPow(base, exp, m = P) {
  let r = 1n, b = mod(base, m), e = exp;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

const modInv = (a, m = P) => modPow(a, m - 2n, m);

function b2n(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

function n2b(n) {
  const out = new Uint8Array(32);
  let x = n;
  for (let i = 31; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
}

function pointAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x) {
    if (p1.y !== p2.y) return null;
    const lam = mod(3n * p1.x * p1.x * modInv(2n * p1.y));
    const x = mod(lam * lam - 2n * p1.x);
    return { x, y: mod(lam * (p1.x - x) - p1.y) };
  }
  const lam = mod((p2.y - p1.y) * modInv(mod(p2.x - p1.x)));
  const x = mod(lam * lam - p1.x - p2.x);
  return { x, y: mod(lam * (p1.x - x) - p1.y) };
}

function pointMul(k, pt = G) {
  let r = null, a = pt, s = mod(k, N);
  while (s > 0n) {
    if (s & 1n) r = pointAdd(r, a);
    a = pointAdd(a, a);
    s >>= 1n;
  }
  return r;
}

function liftX(x) {
  if (x >= P) return null;
  const ySq = mod(modPow(x, 3n) + 7n);
  const y = modPow(ySq, (P + 1n) >> 2n);
  if (mod(y * y) !== ySq) return null;
  return (y & 1n) === 0n ? { x, y } : { x, y: P - y };
}

async function taggedHash(tag, ...parts) {
  const th = await sha256(enc.encode(tag));
  return sha256(concat(th, th, ...parts));
}

/** Chiave pubblica x-only (32 byte) da chiave privata (32 byte). */
export function getPublicKey(privBytes) {
  const d = b2n(privBytes);
  if (d <= 0n || d >= N) throw new Error('chiave privata secp256k1 non valida');
  const pt = pointMul(d);
  return n2b(pt.x);
}

/** Firma BIP-340 Schnorr: ritorna 64 byte (R.x || s). */
export async function signSchnorr(msg32, privBytes, auxRand32 = crypto.getRandomValues(new Uint8Array(32))) {
  if (msg32.length !== 32 || privBytes.length !== 32 || auxRand32.length !== 32) {
    throw new Error('parametri Schnorr non validi');
  }
  const d0 = b2n(privBytes);
  if (d0 <= 0n || d0 >= N) throw new Error('chiave privata secp256k1 non valida');
  const pt = pointMul(d0);
  const d = (pt.y & 1n) === 0n ? d0 : N - d0;
  const px = n2b(pt.x);
  const tHash = await taggedHash('BIP0340/aux', auxRand32);
  const dBytes = n2b(d);
  const t = new Uint8Array(32);
  for (let i = 0; i < 32; i++) t[i] = dBytes[i] ^ tHash[i];
  const k0 = mod(b2n(await taggedHash('BIP0340/nonce', t, px, msg32)), N);
  if (k0 === 0n) throw new Error('nonce Schnorr nullo');
  const R = pointMul(k0);
  const k = (R.y & 1n) === 0n ? k0 : N - k0;
  const rx = n2b(R.x);
  const e = mod(b2n(await taggedHash('BIP0340/challenge', rx, px, msg32)), N);
  const s = mod(k + e * d, N);
  return concat(rx, n2b(s));
}

/** Verifica firma BIP-340 Schnorr (64 byte) su msg32 e pub32 x-only. */
export async function verifySchnorr(sig64, msg32, pub32) {
  if (!(sig64 instanceof Uint8Array) || sig64.length !== 64
      || !(msg32 instanceof Uint8Array) || msg32.length !== 32
      || !(pub32 instanceof Uint8Array) || pub32.length !== 32) return false;
  const Ppt = liftX(b2n(pub32));
  const r = b2n(sig64.subarray(0, 32));
  const s = b2n(sig64.subarray(32, 64));
  if (!Ppt || r >= P || s >= N) return false;
  const e = mod(b2n(await taggedHash('BIP0340/challenge', sig64.subarray(0, 32), pub32, msg32)), N);
  const R = pointAdd(pointMul(s), pointMul(N - e, Ppt));
  return Boolean(R && (R.y & 1n) === 0n && R.x === r);
}
