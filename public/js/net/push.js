/**
 * UrielChat — notifiche AD APP CHIUSA (opt-in).
 *
 * PERCHÉ È OPT-IN: senza server non si può svegliare un'app chiusa. Questa
 * funzione introduce un mini push server (worker/src/push.mjs) che vede SOLO
 * metadati (quale dispositivo vuole svegliare quale, e quando): la notifica è
 * vuota e generica, quindi non ci passa alcun contenuto. È spenta di default e
 * si attiva solo dalle Impostazioni, con la spiegazione in chiaro.
 *
 * COME SI AUTORIZZA (nessuna identità custodita dal server):
 * ogni coppia di contatti ha un "token di sveglia" derivato dai loro segreti
 * ECDH: entrambi i lati lo calcolano da soli e non viaggia mai in rete.
 *   token(→R) = HKDF-SHA256( ECDH(miaEcdhPriv, suaEcdhPub), salt = "urielchat-wake-v1",
 *                            info = "urielchat-wake-token:" + ecdhPub(R) )
 *   hash      = SHA-256("urielchat-wake-v1:" + token)
 * Il token è DIREZIONALE (legato alla chiave di scambio di chi va svegliato,
 * R): se lo fosse per coppia, quando entrambi attivano l'opzione il secondo
 * sovrascriverebbe la registrazione del primo e chi chiama sveglierebbe sé stesso.
 * Chi vuole essere svegliato registra l'hash → la sua sottoscrizione push. Chi
 * chiama presenta il token. Il server confronta gli hash: non può inventarsi un
 * token valido, non può risalire ai contatti, non può leggere nulla.
 */

import { enc, fromHex, toB64url, toHex, sha256 } from '../crypto/util.js';
import { hkdf } from '../crypto/session.js';

export const WAKE_INFO = 'urielchat-wake-v1';
export const PUSH_CFG_KEY = 'urielchat-push-v1';
const WAKE_TIMEOUT_MS = 4000;

/**
 * Token di sveglia DIREZIONALE, calcolabile da entrambi i dispositivi da soli.
 * @param recipient 'contact' = token per svegliare il contatto (chi chiama);
 *                  'me'      = token con cui il contatto sveglierà me (registrazione).
 */
export async function wakeToken(identity, contact, recipient = 'contact') {
  if (!identity?.ecdhPriv || !contact?.ecdhPub) {
    throw new Error('serve la chiave di scambio del contatto');
  }
  const mine = identity.ecdhPubRaw ? toHex(identity.ecdhPubRaw) : identity.ecdhPub;
  const target = recipient === 'me' ? mine : String(contact.ecdhPub);
  if (!target) throw new Error('manca la chiave di scambio del destinatario');
  const peer = await crypto.subtle.importKey('raw', fromHex(String(contact.ecdhPub)),
    { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const z = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'ECDH', public: peer }, identity.ecdhPriv, 256));
  return toB64url(await hkdf(z, enc.encode(WAKE_INFO),
    enc.encode('urielchat-wake-token:' + String(target).toLowerCase()), 32));
}

/** Hash del token: è ciò che il server conserva (mai il token in chiaro). */
export async function wakeTokenHash(token) {
  return toHex(await sha256(enc.encode(WAKE_INFO + ':' + token)));
}

/** Hash con cui ciascun contatto richiamabile potrà svegliare ME (da registrare). */
export async function tokenHashes(identity, contacts) {
  const out = new Set();   // niente duplicati: lo stesso contatto una volta sola
  for (const c of contacts || []) {
    if (!c?.ecdhPub) continue;
    try { out.add(await wakeTokenHash(await wakeToken(identity, c, 'me'))); } catch { /* contatto inutilizzabile */ }
  }
  return [...out];
}

/** Il browser supporta le notifiche push? (serve anche la PWA/HTTPS) */
export function pushSupported(nav = globalThis.navigator) {
  return Boolean(nav && 'serviceWorker' in nav && 'PushManager' in globalThis
    && 'Notification' in globalThis);
}

/**
 * Store di default: in Node `globalThis.localStorage` esiste ma avvisa e non
 * serve (i test passano il proprio store), quindi lo si tocca solo nel browser.
 */
function defaultStore() {
  return typeof window === 'undefined' ? null : globalThis.localStorage;
}

export function loadPushConfig(store = defaultStore()) {
  try {
    const raw = store?.getItem(PUSH_CFG_KEY);
    if (!raw) return { url: '', vapid: '', adminSecret: '', on: false };
    const cfg = JSON.parse(raw);
    return {
      url: String(cfg.url || ''),
      vapid: String(cfg.vapid || ''),
      adminSecret: String(cfg.adminSecret || ''),
      on: cfg.on === true,
    };
  } catch { return { url: '', vapid: '', adminSecret: '', on: false }; }
}

export function savePushConfig(cfg, store = defaultStore()) {
  store?.setItem(PUSH_CFG_KEY, JSON.stringify({
    url: String(cfg?.url || ''),
    vapid: String(cfg?.vapid || ''),
    adminSecret: String(cfg?.adminSecret || ''),
    on: cfg?.on === true,
  }));
}

/** base64url -> Uint8Array (per applicationServerKey). */
function b64urlBytes(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(String(s).replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** Normalizza e valida l'URL del server push. */
export function pushBase(url) {
  const base = String(url || '').trim().replace(/\/+$/, '');
  if (!/^https:\/\//i.test(base)) throw new Error('serve un server push in https');
  return base;
}

const SW_READY_TIMEOUT_MS = 8000;

/**
 * Recupera la registrazione del service worker con un tempo massimo.
 * PERCHÉ: `navigator.serviceWorker.ready` **non si risolve mai** se il service
 * worker non si attiva (es. certificato non valido, SW non registrato): senza
 * questo limite l'attivazione del push resterebbe appesa in silenzio e
 * l'interruttore sembrerebbe "non fare nulla".
 */
async function getRegistration(registration) {
  if (registration) return registration;
  const ready = globalThis.navigator?.serviceWorker?.ready;
  if (!ready) throw new Error('service worker non disponibile: serve HTTPS e l\'app installata');
  return Promise.race([
    ready,
    new Promise((_, reject) => setTimeout(
      () => reject(new Error('il service worker non è attivo: ricarica la pagina e riprova')),
      SW_READY_TIMEOUT_MS)),
  ]);
}

/** GET /push/health — "server raggiungibile?" per le Impostazioni. */
export async function probePush(url, { fetchImpl = globalThis.fetch } = {}) {
  const base = pushBase(url);
  const res = await fetchImpl(base + '/push/health', { method: 'GET' });
  if (!res.ok) throw new Error('risposta ' + res.status);
  const info = await res.json();
  if (!info?.ok) throw new Error('server non pronto');
  if (info.vapid === false) throw new Error('mancano le chiavi VAPID sul server');
  return info;
}

/**
 * Attiva le notifiche ad app chiusa:
 * 1. permesso notifiche; 2. sottoscrizione push; 3. registrazione degli hash
 * dei contatti sul server. Salva la configurazione solo se tutto è andato bene.
 */
export async function enablePush({
  url, vapid, adminSecret = '', identity, contacts,
  registration = null, notification = globalThis.Notification,
  fetchImpl = globalThis.fetch, store = defaultStore(),
  supported = undefined,
} = {}) {
  const base = pushBase(url);
  if (!String(vapid || '').trim()) throw new Error('manca la chiave pubblica VAPID');
  const supporto = supported === undefined ? pushSupported() : supported;
  if (!supporto) throw new Error('questo browser/PWA non supporta le notifiche push');
  const reg = await getRegistration(registration);
  if (!reg?.pushManager) throw new Error('service worker senza supporto push');

  let permesso = notification?.permission;
  if (permesso !== 'granted' && notification?.requestPermission) {
    permesso = await notification.requestPermission();
  }
  if (permesso !== 'granted') throw new Error('permesso notifiche negato');

  let sub = await reg.pushManager.getSubscription();
  const wantedKey = b64urlBytes(String(vapid).trim());
  const currentKey = sub?.options?.applicationServerKey;
  if (sub && currentKey && !sameBytes(new Uint8Array(currentKey), wantedKey)) {
    try { await sub.unsubscribe(); } catch { /* già annullata */ }
    sub = null;
  }
  if (!sub) {
    sub = await reg.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: b64urlBytes(String(vapid).trim()),
    });
  }

  const hashes = await tokenHashes(identity, contacts);
  if (!hashes.length) {
    throw new Error('nessun contatto richiamabile: serve una connessione con QR una volta '
      + 'per far conoscere la chiave di scambio');
  }
  const headers = { 'content-type': 'application/json' };
  const secret = String(adminSecret || '').trim();
  if (secret) headers.authorization = 'Bearer ' + secret;

  const res = await fetchImpl(base + '/push/register', {
    method: 'POST',
    headers,
    body: JSON.stringify({ hashes, subscription: sub.toJSON ? sub.toJSON() : sub }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.error || ('registrazione rifiutata (' + res.status + ')'));
  }
  const out = await res.json().catch(() => ({ count: hashes.length }));
  savePushConfig({ url: base, vapid: String(vapid).trim(), adminSecret: secret, on: true }, store);
  return { count: out.count ?? hashes.length, contacts: hashes.length };
}

/** Rimuove gli hash di un contatto eliminato dal server push (revoca immediata). */
export async function unregisterContactPush({
  url, adminSecret, identity, contact, fetchImpl = globalThis.fetch, store = defaultStore(),
} = {}) {
  const cfg = loadPushConfig(store);
  const rawUrl = url || cfg.url;
  if (!rawUrl || !contact?.ecdhPub) return false;
  let base;
  try { base = pushBase(rawUrl); } catch { return false; }
  const h = await wakeTokenHash(await wakeToken(identity, contact, 'me'));
  const headers = { 'content-type': 'application/json' };
  const secret = String(adminSecret || cfg.adminSecret || '').trim();
  if (secret) headers.authorization = 'Bearer ' + secret;
  try {
    const res = await fetchImpl(base + '/push/unregister', {
      method: 'POST', headers, body: JSON.stringify({ hashes: [h] }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

/** Disattiva: toglie gli hash dal server e annulla SEMPRE la sottoscrizione locale. */
export async function disablePush({
  url, adminSecret, identity, contacts, registration = null,
  fetchImpl = globalThis.fetch, store = defaultStore(),
} = {}) {
  const cfg = loadPushConfig(store);
  let base = '';
  try { base = pushBase(url || cfg.url); } catch { /* disiscrizione locale garantita comunque */ }
  let reg = null;
  try { reg = await getRegistration(registration); } catch { /* niente SW */ }
  const sub = await reg?.pushManager?.getSubscription?.();
  if (base) {
    try {
      const hashes = await tokenHashes(identity, contacts);
      const headers = { 'content-type': 'application/json' };
      const secret = String(adminSecret || cfg.adminSecret || '').trim();
      if (secret) headers.authorization = 'Bearer ' + secret;
      await fetchImpl(base + '/push/unregister', {
        method: 'POST', headers, body: JSON.stringify({ hashes }),
      });
    } catch { /* server irraggiungibile */ }
  }
  try { await sub?.unsubscribe?.(); } catch { /* già annullata */ }
  savePushConfig({ url: base || cfg.url, vapid: cfg.vapid, adminSecret: cfg.adminSecret, on: false }, store);
  return true;
}

/** Micro-PoW SHA-256 anti-spam per endpoint pubblici BYO-Wake. */
export async function solvePow(token, bits = 12) {
  const limit = 1 << Math.max(0, Math.min(20, bits));
  const targetBytes = Math.floor(bits / 8);
  const remBits = bits % 8;
  const mask = remBits ? (0xff << (8 - remBits)) & 0xff : 0;
  for (let n = 0; n < limit * 16; n++) {
    const nonce = n.toString(36);
    const dig = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(token + ':' + nonce)));
    let ok = true;
    for (let i = 0; i < targetBytes; i++) if (dig[i] !== 0) { ok = false; break; }
    if (ok && remBits && (dig[targetBytes] & mask) !== 0) ok = false;
    if (ok) return nonce;
  }
  return '0';
}

/** Registra un capability token random 256-bit (BYO-Wake) sul proprio nodo. */
export async function registerCapability({ url, adminSecret, subscription, fetchImpl = globalThis.fetch }) {
  const base = pushBase(url);
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const token = toB64url(raw);
  const hash = await wakeTokenHash(token);
  const headers = { 'content-type': 'application/json' };
  if (adminSecret) headers.authorization = 'Bearer ' + adminSecret;
  const res = await fetchImpl(base + '/wake/register', {
    method: 'POST', headers, body: JSON.stringify({ hash, subscription }),
  });
  if (!res.ok) throw new Error('registrazione capability rifiutata (' + res.status + ')');
  return { token, hash, wakeUrl: base };
}

/** Revoca un singolo capability token sul proprio nodo. */
export async function revokeCapability({ url, adminSecret, hash, fetchImpl = globalThis.fetch }) {
  const base = pushBase(url);
  const headers = { 'content-type': 'application/json' };
  if (adminSecret) headers.authorization = 'Bearer ' + adminSecret;
  const res = await fetchImpl(base + '/wake/unregister', {
    method: 'POST', headers, body: JSON.stringify({ hash }),
  });
  return res.ok;
}

/**
 * Avvisa il contatto che lo stiamo chiamando (app chiusa):
 * 1. Se `contact.wake` ({ url, token }) è presente, usa il nodo privato del
 *    destinatario (BYO-Wake asimmetrico, funziona anche a push locale spento);
 * 2. Altrimenti usa il server push condiviso se attivato localmente.
 * @returns {Promise<'ok'|'unavailable'|'expired'|'error'|'off'>}
 */
export async function wakeContact({
  identity, contact, fetchImpl = globalThis.fetch,
  store = defaultStore(), timeoutMs = WAKE_TIMEOUT_MS,
} = {}) {
  const cfg = loadPushConfig(store);
  const byo = Boolean(contact?.wake?.url && contact?.wake?.token);
  if (!byo && (!cfg.on || !cfg.url)) return 'off';

  const timer = new AbortController();
  const to = setTimeout(() => timer.abort(), timeoutMs);
  try {
    let endpoint;
    let bodyObj;
    if (byo) {
      endpoint = pushBase(contact.wake.url) + '/wake/ring';
      const pow = await solvePow(contact.wake.token, contact.wake.powBits ?? 0);
      bodyObj = { token: contact.wake.token, pow };
    } else {
      endpoint = pushBase(cfg.url) + '/push/wake';
      bodyObj = { token: await wakeToken(identity, contact) };
    }
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(bodyObj),
      signal: timer.signal,
    });
    if (res.ok) return 'ok';
    if (res.status === 404) return 'unavailable';
    if (res.status === 410) return 'expired';
    return 'error';
  } catch {
    return 'error';
  } finally {
    clearTimeout(to);
  }
}
