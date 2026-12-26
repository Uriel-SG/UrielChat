import { dbGet, dbPut, dbDelete } from './db.js';
import { enc, dec } from '../crypto/util.js';
import { editEntries, scrubRefs } from '../net/msg-ref.js';

export const HISTORY_KEY = 'uriel.history';
export const MAX_HISTORY_FILE_BYTES = 1500000;
const MAX_ENTRIES_PER_CONTACT = 200;
const KEY_ID = 'history-key';

let keyPromise = null;
let keyCreation = null;   // una sola creazione alla volta: due chiavi diverse renderebbero illeggibili i dati
const writeQueue = new Map();

function b64Encode(bytes) {
  let s = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    s += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(s);
}

function b64Decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function isHistoryEnabled() {
  try {
    return localStorage.getItem(HISTORY_KEY) !== '0';
  } catch {
    return true;
  }
}

export function setHistoryEnabled(enabled) {
  try {
    localStorage.setItem(HISTORY_KEY, enabled ? '1' : '0');
  } catch {
    // ignore storage restriction
  }
}

async function getHistoryKey(create = false) {
  if (!keyPromise) {
    keyPromise = dbGet('identity', KEY_ID).catch(() => null);
  }
  let key = await keyPromise;
  if (key) return key;
  if (!create) return null;
  if (!keyCreation) {
    keyCreation = (async () => {
      const fresh = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      await dbPut('identity', fresh, KEY_ID);
      keyPromise = Promise.resolve(fresh);
      return fresh;
    })().finally(() => { keyCreation = null; });
  }
  return keyCreation;
}

/** Dopo un azzeramento del DB la chiave in memoria non esiste più su disco. */
export function forgetHistoryKey() {
  keyPromise = null;
}

function queueContactOp(fp, fn) {
  const prev = writeQueue.get(fp) || Promise.resolve();
  const next = prev.then(fn, fn);
  writeQueue.set(fp, next);
  return next.finally(() => {
    if (writeQueue.get(fp) === next) writeQueue.delete(fp);
  });
}

async function readEntriesUnlocked(fp, store = 'history') {
  if (!fp) return [];
  const rec = await dbGet(store, fp);
  if (!rec || !rec.iv || !rec.ct) return [];
  const key = await getHistoryKey(false);
  if (!key) return [];
  try {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64Decode(rec.iv) }, key, b64Decode(rec.ct));
    const parsed = JSON.parse(dec.decode(new Uint8Array(pt)));
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

async function writeEntriesUnlocked(fp, entries, store = 'history') {
  if (!fp) return;
  if (!entries.length) {
    await dbDelete(store, fp);
    return;
  }
  const key = await getHistoryKey(true);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const payload = enc.encode(JSON.stringify(entries.slice(-MAX_ENTRIES_PER_CONTACT)));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, payload);
  await dbPut(store, { iv: b64Encode(iv), ct: b64Encode(new Uint8Array(ct)) }, fp);
}

/*
 * Messaggi e allegati non ancora consegnati: stessa chiave della cronologia.
 * L'elenco è un solo record; ogni file ha il suo ("<fp>:<id>"), così scrivere un
 * messaggio non costringe a ricifrare tutti gli allegati in attesa.
 */

const isOutboxItem = (it) => Boolean(it) && typeof it.id === 'string' && (
  typeof it.text === 'string'
  || (it.t === 'f' && typeof it.name === 'string' && Number.isInteger(it.size))
  || (it.t === 'l' && Number.isFinite(it.lat) && Number.isFinite(it.lon)));

function outboxRecord(it) {
  const { id, ts } = it;
  if (it.t === 'f') return { id, ts, t: 'f', name: it.name, mime: it.mime, size: it.size, ...(it.re ? { re: it.re } : {}) };
  if (it.t === 'l') return { id, ts, t: 'l', lat: it.lat, lon: it.lon, acc: it.acc ?? null };
  return { id, ts, text: it.text, ...(it.ed ? { ed: true } : {}), ...(it.re ? { re: it.re } : {}) };
}

const outboxFileKey = (fp, id) => fp + ':' + id;

export async function loadOutbox(fp) {
  if (!fp) return [];
  const list = await queueContactOp('outbox:' + fp, () => readEntriesUnlocked(fp, 'outbox'));
  return list.filter(isOutboxItem);
}

/** Contenuto di un file in attesa, o null se non è (più) leggibile. */
export async function loadOutboxFile(fp, id) {
  if (!fp || !id) return null;
  return queueContactOp('outbox:' + fp, async () => {
    const rec = await dbGet('outbox', outboxFileKey(fp, id));
    const key = rec?.iv && rec?.ct ? await getHistoryKey(false) : null;
    if (!key) return null;
    try {
      return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv }, key, rec.ct));
    } catch {
      return null;
    }
  });
}

/**
 * Allinea il disco all'elenco in attesa (i file nuovi arrivano con `bytes`).
 * @returns {Promise<string[]>} id dei file che non è stato possibile salvare
 */
export async function saveOutbox(fp, items) {
  if (!fp || !Array.isArray(items)) return [];
  const wanted = items.slice(-MAX_ENTRIES_PER_CONTACT).map((it) => ({ rec: outboxRecord(it), bytes: it.bytes }));
  return queueContactOp('outbox:' + fp, async () => {
    const stored = new Set((await readEntriesUnlocked(fp, 'outbox')).filter((it) => it?.t === 'f').map((it) => it.id));
    const failed = [];
    for (const { rec, bytes } of wanted) {
      if (rec.t !== 'f' || stored.has(rec.id)) continue;
      try {
        if (!bytes) throw new Error('contenuto mancante');
        const key = await getHistoryKey(true);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes));
        await dbPut('outbox', { iv, ct }, outboxFileKey(fp, rec.id));
      } catch {
        failed.push(rec.id);   // spazio esaurito: il resto si salva comunque
      }
    }
    const list = wanted.map((w) => w.rec).filter((r) => !failed.includes(r.id));
    await writeEntriesUnlocked(fp, list, 'outbox');
    for (const id of stored) {
      if (!list.some((r) => r.id === id)) await dbDelete('outbox', outboxFileKey(fp, id));
    }
    return failed;
  });
}

export async function hasContactHistory(fp) {
  if (!fp) return false;
  const rec = await dbGet('history', fp);
  return !!(rec && rec.iv && rec.ct);
}

export async function loadContactHistory(fp) {
  if (!fp) return [];
  return queueContactOp(fp, () => readEntriesUnlocked(fp));
}

export async function appendHistoryEntry(fp, entry) {
  if (!fp || !entry || !entry.id) return false;
  if (!isHistoryEnabled()) return false;
  if (entry.t === 'f' && (!entry.b64 || (entry.size && entry.size > MAX_HISTORY_FILE_BYTES))) {
    return false;
  }
  return queueContactOp(fp, async () => {
    const list = await readEntriesUnlocked(fp);
    if (list.some((item) => item.id === entry.id)) return true;
    list.push(entry);
    await writeEntriesUnlocked(fp, list);
    return true;
  });
}

export async function deleteHistoryEntry(fp, id) {
  if (!fp || !id) return false;
  return queueContactOp(fp, async () => {
    const list = await readEntriesUnlocked(fp);
    const next = list.filter((item) => item.id !== id);
    if (next.length === list.length && !list.some((item) => item.re?.id === id)) return false;
    await writeEntriesUnlocked(fp, scrubRefs(next, id));   // il testo non deve sopravvivere nelle citazioni
    return true;
  });
}

/** Sostituisce il testo di un messaggio. false se non c'è o se non è di chi lo modifica. */
export async function editHistoryEntry(fp, id, text, out) {
  if (!fp || !id) return false;
  return queueContactOp(fp, async () => {
    const next = editEntries(await readEntriesUnlocked(fp), id, text, out);
    if (!next) return false;
    await writeEntriesUnlocked(fp, next);
    return true;
  });
}

export async function clearContactHistory(fp) {
  if (!fp) return;
  return queueContactOp(fp, () => dbDelete('history', fp));
}

export async function replaceContactHistory(fp, entries) {
  if (!fp || !Array.isArray(entries)) return;
  const clean = entries.filter((e) => e && typeof e.id === 'string').slice(-MAX_ENTRIES_PER_CONTACT);
  return queueContactOp(fp, () => writeEntriesUnlocked(fp, clean));
}
