/**
 * UrielChat — verifica integrità App Shell (SHA-256 dei moduli core serviti).
 */
import { concat, toHex, sha256 } from '../crypto/util.js';

const CORE_FILES = [
  './js/main.js',
  './js/crypto/identity.js',
  './js/crypto/session.js',
  './js/crypto/ml-kem-768.js',
  './js/net/invite.js',
  './js/net/envelope.js',
  './js/net/connect.js',
];

export async function computeAppIntegrity() {
  try {
    const chunks = await Promise.all(CORE_FILES.map(async (p) => {
      const res = await fetch(p, { cache: 'no-store' });
      if (!res.ok) throw new Error('fetch fallito');
      return new Uint8Array(await res.arrayBuffer());
    }));
    const dig = await sha256(concat(...chunks));
    return toHex(dig).slice(0, 16);
  } catch {
    return null;
  }
}
