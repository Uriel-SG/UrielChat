/**
 * UrielChat — IndexedDB minimale.
 *
 * Un solo object store FISICO ('kv'), con namespace logici per dominio
 * (identity, sessioni, cronologia, messaggi in attesa): le chiavi sono "<namespace>:<id>".
 * L'API richiede il nome dello store logico; la mappatura è qui.
 *
 * Auto-guarigione: se una transazione fallisce perché lo store/DB locale è
 * incoerente (NotFoundError da una versione precedente dell'app), il DB
 * locale viene cancellato e l'operazione ritentata una volta da zero.
 */

const DB_NAME = 'urielchat';
const DB_VERSION = 1;
let dbPromise = null;

/** Tutti gli store logici dell'app (prefix -> oggetti salvati). */
const NAMESPACES = new Set(['identity', 'session', 'history', 'outbox', 'vault']);

function openDb() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('kv')) db.createObjectStore('kv');
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => { resetDbPromise(); reject(req.error); };
    req.onblocked = () => { resetDbPromise(); reject(new Error('db bloccato da un\'altra scheda')); };
  });
  return dbPromise;
}

function physKey(ns, key) {
  if (!NAMESPACES.has(ns)) throw new Error('namespace sconosciuto: ' + ns);
  return ns + ':' + key;
}

/** cancello la connessione cached (dopo un reset del DB) */
function resetDbPromise() { dbPromise = null; }

/** Cancella l'intero database locale e ogni connessione cached. */
async function deleteDb() {
  try { (await openDb()).close(); } catch { /* già chiuso */ }
  resetDbPromise();
  await new Promise((resolve) => {
    const req = indexedDB.deleteDatabase(DB_NAME);
    req.onsuccess = () => resolve();
    req.onerror = () => resolve(); // best-effort: seguono nuovi tentativi
    req.onblocked = () => resolve();
  });
}

function txOnce(store, mode, fn) {
  return openDb().then((db) => new Promise((resolve, reject) => {
    const t = db.transaction('kv', mode);
    const req = fn(t.objectStore('kv'));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
    t.onabort = () => reject(t.error || new Error('transazione interrotta'));
  }));
}

/**
 * Esegue un'operazione; su NotFoundError (store mancante / DB corrotto da
 * una versione precedente) resetta il DB locale e riprova una volta.
 */
async function tx(store, mode, fn) {
  physKey(store, ''); // valida il namespace subito (fallimento rapido e chiaro)
  try {
    return await txOnce(store, mode, fn);
  } catch (err) {
    if (err && err.name === 'NotFoundError') {
      await deleteDb();
      return txOnce(store, mode, fn);
    }
    throw err;
  }
}

export const dbGet = (store, key) => tx(store, 'readonly', (s) => s.get(physKey(store, key)));
export const dbPut = (store, value, key) => tx(store, 'readwrite', (s) => s.put(value, physKey(store, key)));
export const dbDelete = (store, key) => tx(store, 'readwrite', (s) => s.delete(physKey(store, key)));

/** Cancella TUTTO (identità, sessioni, cronologia) */
export async function dbWipeAll() {
  try {
    await txOnce('kv', 'readwrite', (s) => s.clear());
  } catch (err) {
    if (err && err.name === 'NotFoundError') {
      await deleteDb();
      return;
    }
    throw err;
  }
}
