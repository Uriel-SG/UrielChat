/**
 * UrielChat — Vault cifrato locale per rubrica contatti e App Lock (PIN + Duress + WebAuthn PRF).
 * - Senza PIN attivo: migra/legge i contatti con formato pulito (pk come hex).
 * - Con PIN attivo: cifra la rubrica in IndexedDB (`vault:contacts`) con AES-256-GCM
 *   tramite una Vault Master Key (VMK) random avvolta dal PIN (PBKDF2-SHA256 210k)
 *   e opzionalmente dalla biometria hardware (WebAuthn PRF + HKDF-SHA256).
 * - Include opzione Duress PIN per wipe silenzioso.
 */
import { dbGet, dbPut, dbDelete, dbWipeAll } from './db.js';
import { enc, dec, toHex, fromHex, constantTimeEqual, sha256 } from '../crypto/util.js';

export const CONTACTS_KEY = 'urielchat-contacts-v1';
const LOCK_CFG_KEY = 'urielchat-lock-v1';
const PBKDF2_ITERS = 210000;
const PRF_INFO = 'urielchat-webauthn-prf-v1';

let unlockedKey = null;

function toB64(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function fromB64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function copyBufferSource(buf) {
  if (!buf) return null;
  if (ArrayBuffer.isView(buf)) return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength).slice(0);
  if (buf instanceof ArrayBuffer) return new Uint8Array(buf).slice(0);
  return new Uint8Array(buf);
}

function normPk(pk) {
  if (!pk) return null;
  if (typeof pk === 'string' && /^[0-9a-f]{130}$/i.test(pk)) return pk.toLowerCase();
  if (pk instanceof Uint8Array) return toHex(pk);
  if (typeof pk === 'object' && pk !== null && typeof pk[0] === 'number') {
    const arr = new Uint8Array(65);
    for (let i = 0; i < 65; i++) arr[i] = pk[i] || 0;
    return arr[0] === 0x04 ? toHex(arr) : null;
  }
  return null;
}

export function normalizeContactsList(list) {
  if (!Array.isArray(list)) return [];
  return list
    .filter((c) => c && c.alias && c.fingerprint)
    .map((c) => ({ ...c, pk: normPk(c.pk) }));
}

function getLockMeta() {
  try {
    const raw = localStorage.getItem(LOCK_CFG_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch { return null; }
}

export function isLockEnabled() {
  return Boolean(getLockMeta()?.saltHex);
}

export function isVaultUnlocked() {
  return !isLockEnabled() || Boolean(unlockedKey);
}

export function lockVault() {
  unlockedKey = null;
}

export function isBiometricSupported() {
  const hasPkc = typeof PublicKeyCredential !== 'undefined'
    || (typeof window !== 'undefined' && Boolean(window.PublicKeyCredential));
  return hasPkc && Boolean(globalThis.navigator?.credentials?.create) && Boolean(globalThis.navigator?.credentials?.get);
}

export function isBiometricEnabled() {
  return Boolean(getLockMeta()?.webauthn?.credIdB64);
}

async function derivePinBits(pin, saltBytes) {
  const base = await crypto.subtle.importKey('raw', enc.encode(String(pin)), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations: PBKDF2_ITERS },
    base,
    512,
  );
  const all = new Uint8Array(bits);
  return { encRaw: all.slice(0, 32), checkRaw: all.slice(32, 64) };
}

async function hkdfSha256(ikm, salt, infoLabel) {
  const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(infoLabel) },
    base,
    256,
  );
  return new Uint8Array(bits);
}

async function importAes(raw) {
  return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function wrapRawKey(wrappingRaw, targetRaw) {
  const key = await importAes(wrappingRaw);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, targetRaw));
  return { ivHex: toHex(iv), ctHex: toHex(ct) };
}

async function unwrapRawKey(wrappingRaw, wrapped) {
  const key = await importAes(wrappingRaw);
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromHex(wrapped.ivHex) },
    key,
    fromHex(wrapped.ctHex),
  );
  return new Uint8Array(pt);
}

export async function setupLock({ pin, duressPin = '' }) {
  const p = String(pin || '');
  if (p.length < 4) throw new Error('il PIN deve avere almeno 4 caratteri');
  if (duressPin && String(duressPin) === p) throw new Error('il PIN Duress deve essere diverso dal PIN normale');

  const existing = await loadVaultContacts();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const { encRaw, checkRaw } = await derivePinBits(p, salt);
  const verifyHash = await sha256(checkRaw);
  checkRaw.fill(0);

  let duressHashHex = '';
  if (duressPin) {
    const dBits = await derivePinBits(duressPin, salt);
    duressHashHex = toHex(await sha256(dBits.checkRaw));
    dBits.encRaw.fill(0); dBits.checkRaw.fill(0);
  }

  const vmk = crypto.getRandomValues(new Uint8Array(32));
  const wrappedByPin = await wrapRawKey(encRaw, vmk);
  encRaw.fill(0);

  localStorage.setItem(LOCK_CFG_KEY, JSON.stringify({
    saltHex: toHex(salt),
    verifyHex: toHex(verifyHash),
    duressHex: duressHashHex,
    wrappedByPin,
  }));

  unlockedKey = await importAes(vmk);
  vmk.fill(0);

  await saveVaultContacts(existing);
  localStorage.removeItem(CONTACTS_KEY);
}

export async function verifyPin(pin) {
  const meta = getLockMeta();
  if (!meta?.saltHex) return 'ok';
  const salt = fromHex(meta.saltHex);
  const { encRaw, checkRaw } = await derivePinBits(String(pin || ''), salt);
  const h = await sha256(checkRaw);
  checkRaw.fill(0);

  if (meta.duressHex && constantTimeEqual(h, fromHex(meta.duressHex))) {
    encRaw.fill(0);
    unlockedKey = null;
    await dbWipeAll();
    try {
      for (const k of Object.keys(localStorage)) if (k.startsWith('urielchat-')) localStorage.removeItem(k);
    } catch {}
    return 'duress';
  }
  if (!constantTimeEqual(h, fromHex(meta.verifyHex))) {
    encRaw.fill(0);
    return 'bad';
  }
  if (meta.wrappedByPin?.ivHex && meta.wrappedByPin?.ctHex) {
    const vmk = await unwrapRawKey(encRaw, meta.wrappedByPin);
    encRaw.fill(0);
    unlockedKey = await importAes(vmk);
    vmk.fill(0);
  } else {
    unlockedKey = await importAes(encRaw);
    encRaw.fill(0);
  }
  return 'ok';
}

export async function enableBiometricLock({ pin, alias = 'UrielChat' }) {
  if (!isLockEnabled()) throw new Error('imposta prima il PIN locale');
  if (!isBiometricSupported()) throw new Error('WebAuthn non supportato da questo browser');
  const meta = getLockMeta();
  const salt = fromHex(meta.saltHex);
  const { encRaw, checkRaw } = await derivePinBits(String(pin || ''), salt);
  const h = await sha256(checkRaw);
  checkRaw.fill(0);

  if (!constantTimeEqual(h, fromHex(meta.verifyHex))) {
    encRaw.fill(0);
    throw new Error('PIN non valido');
  }

  let vmk;
  if (meta.wrappedByPin?.ivHex && meta.wrappedByPin?.ctHex) {
    vmk = await unwrapRawKey(encRaw, meta.wrappedByPin);
  } else {
    vmk = encRaw.slice(0);
    meta.wrappedByPin = await wrapRawKey(encRaw, vmk);
  }
  encRaw.fill(0);

  const rpId = (typeof location !== 'undefined' && location.hostname) ? location.hostname : 'localhost';
  const prfSalt = crypto.getRandomValues(new Uint8Array(32));
  const userId = crypto.getRandomValues(new Uint8Array(16));
  const label = String(alias || 'UrielChat');

  let cred;
  try {
    cred = await navigator.credentials.create({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rp: { name: 'UrielChat', id: rpId },
        user: { id: userId, name: label, displayName: label },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          userVerification: 'required',
          residentKey: 'preferred',
        },
        timeout: 60000,
        extensions: { prf: { eval: { first: prfSalt } } },
      },
    });
  } catch (err) {
    vmk.fill(0);
    throw err;
  }

  if (!cred) {
    vmk.fill(0);
    throw new Error('registrazione biometria annullata');
  }

  const createPrf = cred.getClientExtensionResults?.()?.prf;
  if (!createPrf?.enabled) {
    vmk.fill(0);
    throw new Error('biometria PRF non supportata da questo browser/dispositivo');
  }

  let prfFirst = createPrf.results?.first;
  if (!prfFirst) {
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId,
        allowCredentials: [{ type: 'public-key', id: cred.rawId }],
        userVerification: 'required',
        timeout: 60000,
        extensions: { prf: { eval: { first: prfSalt } } },
      },
    });
    prfFirst = assertion?.getClientExtensionResults?.()?.prf?.results?.first;
  }
  if (!prfFirst) {
    vmk.fill(0);
    throw new Error('output PRF biometrico non disponibile');
  }

  const prfBytes = copyBufferSource(prfFirst);
  const wrapKeyRaw = await hkdfSha256(prfBytes, prfSalt, PRF_INFO);
  prfBytes.fill(0);
  const wrappedByPrf = await wrapRawKey(wrapKeyRaw, vmk);
  wrapKeyRaw.fill(0);

  meta.webauthn = {
    credIdB64: toB64(new Uint8Array(cred.rawId)),
    prfSaltHex: toHex(prfSalt),
    wrappedByPrf,
  };
  localStorage.setItem(LOCK_CFG_KEY, JSON.stringify(meta));
  unlockedKey = await importAes(vmk);
  vmk.fill(0);
}

export async function unlockWithBiometric() {
  const meta = getLockMeta();
  const wa = meta?.webauthn;
  if (!wa?.credIdB64 || !wa?.prfSaltHex || !wa?.wrappedByPrf?.ivHex || !wa?.wrappedByPrf?.ctHex) {
    return 'bad';
  }
  const rpId = (typeof location !== 'undefined' && location.hostname) ? location.hostname : 'localhost';
  const prfSalt = fromHex(wa.prfSaltHex);
  try {
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId,
        allowCredentials: [{ type: 'public-key', id: fromB64(wa.credIdB64) }],
        userVerification: 'required',
        timeout: 60000,
        extensions: { prf: { eval: { first: prfSalt } } },
      },
    });
    const prfFirst = assertion?.getClientExtensionResults?.()?.prf?.results?.first;
    if (!prfFirst) return 'bad';

    const prfBytes = copyBufferSource(prfFirst);
    const wrapKeyRaw = await hkdfSha256(prfBytes, prfSalt, PRF_INFO);
    prfBytes.fill(0);
    try {
      const vmk = await unwrapRawKey(wrapKeyRaw, wa.wrappedByPrf);
      unlockedKey = await importAes(vmk);
      vmk.fill(0);
      return 'ok';
    } finally {
      wrapKeyRaw.fill(0);
    }
  } catch {
    return 'bad';
  }
}

export function disableBiometricLock() {
  const meta = getLockMeta();
  if (!meta?.webauthn) return;
  delete meta.webauthn;
  localStorage.setItem(LOCK_CFG_KEY, JSON.stringify(meta));
}

export async function clearLock() {
  const list = await loadVaultContacts();
  localStorage.removeItem(LOCK_CFG_KEY);
  unlockedKey = null;
  await dbDelete('vault', 'contacts').catch(() => {});
  localStorage.setItem(CONTACTS_KEY, JSON.stringify(list));
}

export async function loadVaultContacts() {
  let localList = [];
  try {
    localList = normalizeContactsList(JSON.parse(localStorage.getItem(CONTACTS_KEY) || '[]'));
  } catch { localList = []; }

  if (!isLockEnabled()) return localList;
  if (!unlockedKey) return [];

  const rec = await dbGet('vault', 'contacts');
  if (!rec?.iv || !rec?.ct) return localList;
  try {
    const pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(rec.iv) },
      unlockedKey,
      new Uint8Array(rec.ct),
    );
    const list = normalizeContactsList(JSON.parse(dec.decode(pt)));
    if (localList.length) {
      const merged = [...list];
      for (const c of localList) {
        if (!merged.some((x) => x.fingerprint === c.fingerprint)) merged.push(c);
      }
      await saveVaultContacts(merged);
      localStorage.removeItem(CONTACTS_KEY);
      return merged;
    }
    return list;
  } catch {
    return [];
  }
}

export async function saveVaultContacts(list) {
  const norm = normalizeContactsList(list);
  if (!isLockEnabled()) {
    localStorage.setItem(CONTACTS_KEY, JSON.stringify(norm));
    return;
  }
  if (!unlockedKey) throw new Error('vault bloccato');
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    unlockedKey,
    enc.encode(JSON.stringify(norm)),
  ));
  await dbPut('vault', { iv, ct }, 'contacts');
  localStorage.removeItem(CONTACTS_KEY);
}
