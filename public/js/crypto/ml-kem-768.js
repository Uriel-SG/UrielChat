/**
 * UrielChat — FIPS 203 ML-KEM-768 (Kyber-768) in pure JS senza dipendenze.
 *
 * Implementa:
 *  - Spugna Keccak-f[1600]: SHA3-256, SHA3-512, SHAKE128, SHAKE256
 *  - ML-KEM-768 (k=3, q=3329, n=256, eta1=eta2=2, du=10, dv=4)
 *  - Validazione modulus FIPS 203 §7.2 su ek e rigetto implicito FO in constant-time.
 */

const Q = 3329;
const N = 256;
const K = 3;
const DU = 10;
const DV = 4;
const INV_N = 3303; // 128^-1 mod 3329

export const ML_KEM_768_EK_BYTES = 1184;
export const ML_KEM_768_DK_BYTES = 2400;
export const ML_KEM_768_CT_BYTES = 1088;
export const ML_KEM_768_SS_BYTES = 32;

/* ==================== Keccak-f[1600] (SHA3 / SHAKE) ==================== */

const KECCAK_RC_LO = new Uint32Array(24);
const KECCAK_RC_HI = new Uint32Array(24);
{
  let r = 0x01;
  for (let round = 0; round < 24; round++) {
    let lo = 0;
    let hi = 0;
    for (let j = 0; j < 7; j++) {
      if (r & 0x01) {
        const bitPos = (1 << j) - 1;
        if (bitPos < 32) lo |= (1 << bitPos);
        else hi |= (1 << (bitPos - 32));
      }
      r = ((r << 1) ^ ((r & 0x80) ? 0x71 : 0)) & 0xff;
    }
    KECCAK_RC_LO[round] = lo >>> 0;
    KECCAK_RC_HI[round] = hi >>> 0;
  }
}

const KECCAK_ROTC = new Uint8Array(25);
{
  let x = 1;
  let y = 0;
  for (let t = 0; t < 24; t++) {
    KECCAK_ROTC[x + 5 * y] = (((t + 1) * (t + 2)) / 2) % 64;
    const nx = y;
    const ny = (2 * x + 3 * y) % 5;
    x = nx;
    y = ny;
  }
}

const PI_IDX = new Uint8Array(25);
for (let y = 0; y < 5; y++) {
  for (let x = 0; x < 5; x++) {
    PI_IDX[x + 5 * y] = y + 5 * ((2 * x + 3 * y) % 5);
  }
}

function keccakF(s) {
  const cLo = new Uint32Array(5);
  const cHi = new Uint32Array(5);
  const dLo = new Uint32Array(5);
  const dHi = new Uint32Array(5);
  const bLo = new Uint32Array(25);
  const bHi = new Uint32Array(25);

  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      cLo[x] = s[x * 2] ^ s[(x + 5) * 2] ^ s[(x + 10) * 2] ^ s[(x + 15) * 2] ^ s[(x + 20) * 2];
      cHi[x] = s[x * 2 + 1] ^ s[(x + 5) * 2 + 1] ^ s[(x + 10) * 2 + 1] ^ s[(x + 15) * 2 + 1] ^ s[(x + 20) * 2 + 1];
    }
    for (let x = 0; x < 5; x++) {
      const xp = (x + 1) % 5;
      const xm = (x + 4) % 5;
      const rLo = (cLo[xp] << 1) | (cHi[xp] >>> 31);
      const rHi = (cHi[xp] << 1) | (cLo[xp] >>> 31);
      dLo[x] = cLo[xm] ^ rLo;
      dHi[x] = cHi[xm] ^ rHi;
    }
    for (let i = 0; i < 25; i++) {
      const x = i % 5;
      const lo = s[i * 2] ^ dLo[x];
      const hi = s[i * 2 + 1] ^ dHi[x];
      const rot = KECCAK_ROTC[i];
      const pi = PI_IDX[i];
      if (rot === 0) {
        bLo[pi] = lo;
        bHi[pi] = hi;
      } else if (rot < 32) {
        bLo[pi] = (lo << rot) | (hi >>> (32 - rot));
        bHi[pi] = (hi << rot) | (lo >>> (32 - rot));
      } else if (rot === 32) {
        bLo[pi] = hi;
        bHi[pi] = lo;
      } else {
        const r = rot - 32;
        bLo[pi] = (hi << r) | (lo >>> (32 - r));
        bHi[pi] = (lo << r) | (hi >>> (32 - r));
      }
    }
    for (let y = 0; y < 5; y++) {
      const row = y * 5;
      for (let x = 0; x < 5; x++) {
        const i = row + x;
        const i1 = row + ((x + 1) % 5);
        const i2 = row + ((x + 2) % 5);
        s[i * 2] = bLo[i] ^ ((~bLo[i1]) & bLo[i2]);
        s[i * 2 + 1] = bHi[i] ^ ((~bHi[i1]) & bHi[i2]);
      }
    }
    s[0] ^= KECCAK_RC_LO[round];
    s[1] ^= KECCAK_RC_HI[round];
  }
}

function xorBlock(stateBytes, data, offset, len) {
  for (let i = 0; i < len; i++) stateBytes[i] ^= data[offset + i];
}

function createSponge(rate, suffix) {
  const state = new Uint32Array(50);
  const stateBytes = new Uint8Array(state.buffer);
  let pos = 0;
  let squeezing = false;

  return {
    absorb(chunk) {
      if (squeezing) throw new Error('impossibile assorbire dopo squeeze');
      let off = 0;
      while (off < chunk.length) {
        const take = Math.min(rate - pos, chunk.length - off);
        for (let i = 0; i < take; i++) stateBytes[pos + i] ^= chunk[off + i];
        pos += take;
        off += take;
        if (pos === rate) {
          keccakF(state);
          pos = 0;
        }
      }
    },
    squeeze(outLen) {
      if (!squeezing) {
        stateBytes[pos] ^= suffix;
        stateBytes[rate - 1] ^= 0x80;
        keccakF(state);
        pos = 0;
        squeezing = true;
      }
      const out = new Uint8Array(outLen);
      let off = 0;
      while (off < outLen) {
        if (pos === rate) {
          keccakF(state);
          pos = 0;
        }
        const take = Math.min(rate - pos, outLen - off);
        out.set(stateBytes.subarray(pos, pos + take), off);
        pos += take;
        off += take;
      }
      return out;
    },
    wipe() { state.fill(0); },
  };
}

function keccakHash(rate, suffix, input, outLen) {
  const s = new Uint32Array(50);
  const sBytes = new Uint8Array(s.buffer);
  let off = 0;
  while (input.length - off >= rate) {
    xorBlock(sBytes, input, off, rate);
    keccakF(s);
    off += rate;
  }
  const rem = input.length - off;
  xorBlock(sBytes, input, off, rem);
  sBytes[rem] ^= suffix;
  sBytes[rate - 1] ^= 0x80;
  keccakF(s);
  const out = new Uint8Array(outLen);
  let outOff = 0;
  while (outOff < outLen) {
    const take = Math.min(rate, outLen - outOff);
    out.set(sBytes.subarray(0, take), outOff);
    outOff += take;
    if (outOff < outLen) keccakF(s);
  }
  s.fill(0);
  return out;
}

export function sha3_256(data) { return keccakHash(136, 0x06, data, 32); }
export function sha3_512(data) { return keccakHash(72, 0x06, data, 64); }
export function shake128(data, outLen) { return keccakHash(168, 0x1f, data, outLen); }
export function shake256(data, outLen) { return keccakHash(136, 0x1f, data, outLen); }

/* ==================== Aritmetica NTT & Polinomi mod 3329 ==================== */

function bitRev7(x) {
  let r = 0;
  for (let i = 0; i < 7; i++) {
    r = (r << 1) | ((x >> i) & 1);
  }
  return r;
}

function powMod(base, exp) {
  let res = 1;
  let b = base % Q;
  let e = exp;
  while (e > 0) {
    if (e & 1) res = (res * b) % Q;
    b = (b * b) % Q;
    e >>= 1;
  }
  return res;
}

const ZETAS = new Int32Array(128);
const GAMMA = new Int32Array(128);
for (let i = 0; i < 128; i++) {
  const br = bitRev7(i);
  ZETAS[i] = powMod(17, br);
  GAMMA[i] = powMod(17, 2 * br + 1);
}

function ntt(f) {
  const r = new Int32Array(f);
  let i = 1;
  for (let len = 128; len >= 2; len >>= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i++];
      for (let j = start; j < start + len; j++) {
        const t = (zeta * r[j + len]) % Q;
        r[j + len] = (r[j] - t + Q) % Q;
        r[j] = (r[j] + t) % Q;
      }
    }
  }
  return r;
}

function invNtt(f) {
  const r = new Int32Array(f);
  let i = 127;
  for (let len = 2; len <= 128; len <<= 1) {
    for (let start = 0; start < N; start += 2 * len) {
      const zeta = ZETAS[i--];
      for (let j = start; j < start + len; j++) {
        const t = r[j];
        r[j] = (t + r[j + len]) % Q;
        r[j + len] = (zeta * ((r[j + len] - t + Q) % Q)) % Q;
      }
    }
  }
  for (let j = 0; j < N; j++) r[j] = (r[j] * INV_N) % Q;
  return r;
}

function multiplyNtts(a, b, acc = null) {
  const out = acc || new Int32Array(N);
  for (let i = 0; i < 128; i++) {
    const a0 = a[2 * i];
    const a1 = a[2 * i + 1];
    const b0 = b[2 * i];
    const b1 = b[2 * i + 1];
    const c0 = (a0 * b0 + ((a1 * b1) % Q) * GAMMA[i]) % Q;
    const c1 = (a0 * b1 + a1 * b0) % Q;
    out[2 * i] = (out[2 * i] + c0) % Q;
    out[2 * i + 1] = (out[2 * i + 1] + c1) % Q;
  }
  return out;
}

function addPoly(a, b) {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) out[i] = (a[i] + b[i]) % Q;
  return out;
}

function subPoly(a, b) {
  const out = new Int32Array(N);
  for (let i = 0; i < N; i++) out[i] = (a[i] - b[i] + Q) % Q;
  return out;
}

/* ==================== Campionamento & Codifica FIPS 203 ==================== */

function sampleNtt(rho, jByte, iByte) {
  const sponge = createSponge(168, 0x1f);
  const seed = new Uint8Array(34);
  seed.set(rho, 0);
  seed[32] = jByte;
  seed[33] = iByte;
  sponge.absorb(seed);

  const a = new Int32Array(N);
  let idx = 0;
  while (idx < N) {
    const block = sponge.squeeze(168);
    for (let pos = 0; pos + 3 <= block.length && idx < N; pos += 3) {
      const b0 = block[pos];
      const b1 = block[pos + 1];
      const b2 = block[pos + 2];
      const d1 = b0 | ((b1 & 0x0f) << 8);
      const d2 = (b1 >> 4) | (b2 << 4);
      if (d1 < Q) a[idx++] = d1;
      if (d2 < Q && idx < N) a[idx++] = d2;
    }
  }
  sponge.wipe();
  return a;
}

function prfEta2(sigma, nonce) {
  const buf = new Uint8Array(33);
  buf.set(sigma, 0);
  buf[32] = nonce;
  const out = shake256(buf, 128);
  buf.fill(0);
  return out;
}

function samplePolyCbd2(bytes) {
  const f = new Int32Array(N);
  for (let i = 0; i < 128; i++) {
    const b = bytes[i];
    const x0 = (b & 1) + ((b >> 1) & 1);
    const y0 = ((b >> 2) & 1) + ((b >> 3) & 1);
    f[2 * i] = (x0 - y0 + Q) % Q;
    const x1 = ((b >> 4) & 1) + ((b >> 5) & 1);
    const y1 = ((b >> 6) & 1) + ((b >> 7) & 1);
    f[2 * i + 1] = (x1 - y1 + Q) % Q;
  }
  return f;
}

function compress(x, d) {
  const mask = (1 << d) - 1;
  return (((x << d) * 2 + Q) / (2 * Q) | 0) & mask;
}

function decompress(y, d) {
  return (y * Q + (1 << (d - 1))) >> d;
}

function byteEncode(f, d) {
  const out = new Uint8Array(32 * d);
  let acc = 0;
  let bits = 0;
  let pos = 0;
  const mask = (1 << d) - 1;
  for (let i = 0; i < N; i++) {
    acc |= (f[i] & mask) << bits;
    bits += d;
    while (bits >= 8) {
      out[pos++] = acc & 0xff;
      acc >>>= 8;
      bits -= 8;
    }
  }
  return out;
}

function byteDecode(bytes, d, checkModQ = false) {
  const f = new Int32Array(N);
  let acc = 0;
  let bits = 0;
  let pos = 0;
  const mask = (1 << d) - 1;
  for (let i = 0; i < N; i++) {
    while (bits < d) {
      acc |= bytes[pos++] << bits;
      bits += 8;
    }
    const val = acc & mask;
    if (checkModQ && val >= Q) {
      throw new Error('chiave ML-KEM-768 non valida: coefficiente >= q');
    }
    f[i] = d === 12 ? (val % Q) : val;
    acc >>>= d;
    bits -= d;
  }
  return f;
}

function concatBytes(...arrs) {
  let len = 0;
  for (const a of arrs) len += a.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

/* ==================== K-PKE (KeyGen / Encrypt / Decrypt) ==================== */

function kpkeKeyGen(d) {
  const gIn = new Uint8Array(33);
  gIn.set(d, 0);
  gIn[32] = K;
  const gOut = sha3_512(gIn);
  const rho = gOut.slice(0, 32);
  const sigma = gOut.slice(32, 64);
  gIn.fill(0);
  gOut.fill(0);

  const aHat = [];
  for (let i = 0; i < K; i++) {
    aHat[i] = [];
    for (let j = 0; j < K; j++) {
      aHat[i][j] = sampleNtt(rho, j, i);
    }
  }

  let nonce = 0;
  const sHat = [];
  const eHat = [];
  for (let i = 0; i < K; i++) {
    const prf = prfEta2(sigma, nonce++);
    sHat.push(ntt(samplePolyCbd2(prf)));
    prf.fill(0);
  }
  for (let i = 0; i < K; i++) {
    const prf = prfEta2(sigma, nonce++);
    eHat.push(ntt(samplePolyCbd2(prf)));
    prf.fill(0);
  }
  sigma.fill(0);

  const tHat = [];
  for (let i = 0; i < K; i++) {
    const acc = new Int32Array(N);
    for (let j = 0; j < K; j++) multiplyNtts(aHat[i][j], sHat[j], acc);
    tHat.push(addPoly(acc, eHat[i]));
  }

  const ek = new Uint8Array(ML_KEM_768_EK_BYTES);
  const dkPke = new Uint8Array(384 * K);
  for (let i = 0; i < K; i++) {
    ek.set(byteEncode(tHat[i], 12), i * 384);
    dkPke.set(byteEncode(sHat[i], 12), i * 384);
  }
  ek.set(rho, 384 * K);
  return { ekPke: ek, dkPke };
}

function kpkeEncrypt(ek, m, r) {
  const tHat = [];
  for (let i = 0; i < K; i++) {
    tHat.push(byteDecode(ek.subarray(i * 384, (i + 1) * 384), 12));
  }
  const rho = ek.subarray(384 * K, 384 * K + 32);

  let nonce = 0;
  const yHat = [];
  const e1 = [];
  for (let i = 0; i < K; i++) {
    const prf = prfEta2(r, nonce++);
    yHat.push(ntt(samplePolyCbd2(prf)));
    prf.fill(0);
  }
  for (let i = 0; i < K; i++) {
    const prf = prfEta2(r, nonce++);
    e1.push(samplePolyCbd2(prf));
    prf.fill(0);
  }
  const prfE2 = prfEta2(r, nonce++);
  const e2 = samplePolyCbd2(prfE2);
  prfE2.fill(0);

  const u = [];
  for (let i = 0; i < K; i++) {
    const acc = new Int32Array(N);
    for (let j = 0; j < K; j++) {
      // A_hat^T[i][j] = A_hat[j][i] = sampleNtt(rho, i, j)
      const aTij = sampleNtt(rho, i, j);
      multiplyNtts(aTij, yHat[j], acc);
    }
    u.push(addPoly(invNtt(acc), e1[i]));
  }

  const vAcc = new Int32Array(N);
  for (let j = 0; j < K; j++) multiplyNtts(tHat[j], yHat[j], vAcc);
  const mBits = byteDecode(m, 1);
  const mu = new Int32Array(N);
  for (let i = 0; i < N; i++) mu[i] = decompress(mBits[i], 1);
  const v = addPoly(addPoly(invNtt(vAcc), e2), mu);

  const c1 = new Uint8Array(K * 32 * DU);
  for (let i = 0; i < K; i++) {
    const uc = new Int32Array(N);
    for (let j = 0; j < N; j++) uc[j] = compress(u[i][j], DU);
    c1.set(byteEncode(uc, DU), i * 32 * DU);
  }
  const vc = new Int32Array(N);
  for (let i = 0; i < N; i++) vc[i] = compress(v[i], DV);
  const c2 = byteEncode(vc, DV);

  return concatBytes(c1, c2);
}

function kpkeDecrypt(dkPke, ct) {
  const c1Len = K * 32 * DU;
  const u = [];
  for (let i = 0; i < K; i++) {
    const comp = byteDecode(ct.subarray(i * 32 * DU, (i + 1) * 32 * DU), DU);
    const poly = new Int32Array(N);
    for (let j = 0; j < N; j++) poly[j] = decompress(comp[j], DU);
    u.push(ntt(poly));
  }
  const vComp = byteDecode(ct.subarray(c1Len, c1Len + 32 * DV), DV);
  const v = new Int32Array(N);
  for (let i = 0; i < N; i++) v[i] = decompress(vComp[i], DV);

  const acc = new Int32Array(N);
  for (let i = 0; i < K; i++) {
    const sHat = byteDecode(dkPke.subarray(i * 384, (i + 1) * 384), 12);
    multiplyNtts(sHat, u[i], acc);
  }
  const w = subPoly(v, invNtt(acc));
  const mPoly = new Int32Array(N);
  for (let i = 0; i < N; i++) mPoly[i] = compress(w[i], 1);
  return byteEncode(mPoly, 1);
}

/* ==================== API pubblica ML-KEM-768 (FIPS 203) ==================== */

/** Valida formalmente una chiave di incapsulamento ML-KEM-768 (§7.2). */
export function validateMlKem768Ek(ek) {
  if (!(ek instanceof Uint8Array) || ek.length !== ML_KEM_768_EK_BYTES) {
    throw new Error('chiave ML-KEM-768 di lunghezza errata');
  }
  for (let i = 0; i < K; i++) {
    byteDecode(ek.subarray(i * 384, (i + 1) * 384), 12, true);
  }
}

/** Genera una coppia di chiavi ML-KEM-768 ({ ek: 1184B, dk: 2400B }). */
export function mlKem768KeyGen(seed64 = null) {
  let d;
  let z;
  if (seed64) {
    if (!(seed64 instanceof Uint8Array) || seed64.length !== 64) {
      throw new Error('seed ML-KEM-768 deve essere 64 byte');
    }
    d = seed64.subarray(0, 32);
    z = seed64.subarray(32, 64);
  } else {
    d = crypto.getRandomValues(new Uint8Array(32));
    z = crypto.getRandomValues(new Uint8Array(32));
  }

  const { ekPke, dkPke } = kpkeKeyGen(d);
  const h = sha3_256(ekPke);
  const dk = concatBytes(dkPke, ekPke, h, z);
  dkPke.fill(0);
  if (!seed64) {
    d.fill(0);
    z.fill(0);
  }
  return { ek: ekPke, dk };
}

/** Incapsula un segreto condiviso da 32 byte verso ek ({ ct: 1088B, ss: 32B }). */
export function mlKem768Encaps(ek, m32 = null) {
  validateMlKem768Ek(ek);
  let m;
  if (m32) {
    if (!(m32 instanceof Uint8Array) || m32.length !== 32) {
      throw new Error('randomness m ML-KEM-768 deve essere 32 byte');
    }
    m = m32;
  } else {
    m = crypto.getRandomValues(new Uint8Array(32));
  }

  const h = sha3_256(ek);
  const g = sha3_512(concatBytes(m, h));
  const ss = g.slice(0, 32);
  const r = g.subarray(32, 64);
  const ct = kpkeEncrypt(ek, m, r);
  g.fill(0);
  if (!m32) m.fill(0);
  return { ct, ss };
}

/** Decapsula ct usando dk con rigetto implicito Fujisaki-Okamoto (32 byte). */
export function mlKem768Decaps(dk, ct) {
  if (!(dk instanceof Uint8Array) || dk.length !== ML_KEM_768_DK_BYTES) {
    throw new Error('chiave segreta ML-KEM-768 non valida');
  }
  if (!(ct instanceof Uint8Array) || ct.length !== ML_KEM_768_CT_BYTES) {
    throw new Error('ciphertext ML-KEM-768 non valido');
  }

  const dkPke = dk.subarray(0, 1152);
  const ekPke = dk.subarray(1152, 2336);
  const h = dk.subarray(2336, 2368);
  const z = dk.subarray(2368, 2400);

  const mPrime = kpkeDecrypt(dkPke, ct);
  const g = sha3_512(concatBytes(mPrime, h));
  const kPrime = g.subarray(0, 32);
  const rPrime = g.subarray(32, 64);
  const kBar = shake256(concatBytes(z, ct), 32);
  const cPrime = kpkeEncrypt(ekPke, mPrime, rPrime);

  let diff = 0;
  for (let i = 0; i < ML_KEM_768_CT_BYTES; i++) diff |= ct[i] ^ cPrime[i];
  const badMask = ((diff | -diff) >> 31) & 0xff; // 0x00 se identici, 0xff se diversi

  const ss = new Uint8Array(ML_KEM_768_SS_BYTES);
  for (let i = 0; i < ML_KEM_768_SS_BYTES; i++) {
    ss[i] = (kPrime[i] & (~badMask & 0xff)) | (kBar[i] & badMask);
  }

  mPrime.fill(0);
  g.fill(0);
  kBar.fill(0);
  cPrime.fill(0);
  return ss;
}
