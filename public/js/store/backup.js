/**
 * UrielChat — backup cifrato locale (.urielbackup, formato UBK1).
 *
 * PBKDF2-SHA256 (310.000 iterazioni, salt 16 byte) + AES-256-GCM (IV 12 byte,
 * AAD 'urielchat-backup-v1'). Zero server, zero librerie esterne.
 */

import { enc, dec, toB64url, fromB64url } from '../crypto/util.js';

export const BACKUP_MAGIC = 'UBK1';
export const BACKUP_ITERATIONS = 310000;
const BACKUP_AAD = enc.encode('urielchat-backup-v1');
const MAX_BACKUP_BYTES = 25 * 1024 * 1024;

/**
 * Criteri password:
 * - almeno 10 caratteri
 * - almeno 1 maiuscola, 1 minuscola, 1 numero, 1 simbolo
 */
export function validateBackupPassword(password) {
  const pw = String(password ?? '');
  if (pw.length < 10) return { ok: false, reason: 'len' };
  if (!/[A-Z]/.test(pw)) return { ok: false, reason: 'upper' };
  if (!/[a-z]/.test(pw)) return { ok: false, reason: 'lower' };
  if (!/[0-9]/.test(pw)) return { ok: false, reason: 'digit' };
  if (!/[^A-Za-z0-9]/.test(pw)) return { ok: false, reason: 'symbol' };
  return { ok: true };
}

async function deriveBackupKey(password, salt, iterations = BACKUP_ITERATIONS) {
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']);
}

export async function encryptBackupPayload(payload, password, { iterations = BACKUP_ITERATIONS } = {}) {
  const check = validateBackupPassword(password);
  if (!check.ok) throw new Error('password non conforme ai criteri (' + check.reason + ')');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveBackupKey(password, salt, iterations);
  const plain = enc.encode(JSON.stringify(payload));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: BACKUP_AAD }, key, plain));
  return JSON.stringify({
    magic: BACKUP_MAGIC,
    kdf: 'PBKDF2-SHA256',
    iter: iterations,
    salt: toB64url(salt),
    iv: toB64url(iv),
    ct: toB64url(ct),
  });
}

export async function decryptBackupPayload(rawText, password) {
  if (typeof rawText !== 'string' || rawText.length > MAX_BACKUP_BYTES) {
    throw new Error('file di backup non valido');
  }
  let parsed;
  try { parsed = JSON.parse(rawText); } catch {
    throw new Error('file di backup corrotto');
  }
  if (!parsed || parsed.magic !== BACKUP_MAGIC || parsed.kdf !== 'PBKDF2-SHA256'
      || typeof parsed.salt !== 'string' || typeof parsed.iv !== 'string' || typeof parsed.ct !== 'string') {
    throw new Error('formato backup non supportato');
  }
  const iter = Number(parsed.iter);
  if (!Number.isInteger(iter) || iter < 100000 || iter > 2000000) {
    throw new Error('parametri KDF non validi');
  }
  const salt = fromB64url(parsed.salt);
  const iv = fromB64url(parsed.iv);
  const ct = fromB64url(parsed.ct);
  if (salt.length !== 16 || iv.length !== 12 || ct.length < 17) {
    throw new Error('dati cifrati non validi');
  }
  const key = await deriveBackupKey(String(password ?? ''), salt, iter);
  let pt;
  try {
    pt = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: BACKUP_AAD }, key, ct);
  } catch {
    throw new Error('password errata o file danneggiato');
  }
  const obj = JSON.parse(dec.decode(new Uint8Array(pt)));
  if (!obj || typeof obj !== 'object' || obj.v !== 1) {
    throw new Error('contenuto backup non valido');
  }
  return obj;
}
