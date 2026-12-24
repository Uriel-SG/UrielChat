/**
 * UrielChat — "squillo" per i contatti salvati.
 *
 * SCOPO: se un contatto salvato preme "Collegati", l'altro dispositivo deve
 * ACCORGERSENE anche se l'utente non ha toccato nulla (notifica + banner).
 * Senza server non esiste un push vero: questo listener funziona mentre l'app
 * è aperta (anche in secondo piano, se il browser non la sospende).
 *
 * COME: ci si iscrive alla stanza `offer` di ogni contatto salvato — la stessa
 * in cui l'host deposita il proprio invito (vedi rendezvous-flow.js). Le buste
 * sono cifrate per noi, quindi il bus/relay non vede nulla.
 *
 * ANTI-RUMORE (due filtri, entrambi necessari):
 *  1. l'`id` della busta è memorizzato: la ripubblicazione periodica della
 *     stessa offerta NON produce squilli ripetuti;
 *  2. l'invito deve appartenere DAVVERO al contatto atteso: si ricalcola
 *     l'impronta da pk+ecdhPub firmati. Così si scartano sia l'eco dei propri
 *     inviti (un broker può rimandare al mittente) sia i tentativi di terzi.
 */

import { deriveSecretCallRooms, ROOM_EPOCH_MS } from './rendezvous.js';
import { openEnvelope } from './envelope.js';
import { decodePayload, fingerprintOf, verifyInviteSignature, INVITE_PREFIX } from './invite.js';
import { concat, enc, toB64url, fromB64url, toHex } from '../crypto/util.js';

/* ---------- squillo firmato (UCR1) ---------- */

/**
 * Perché uno squillo SEPARATO dall'invito: il ruolo host/joiner dipende
 * dall'ordine delle impronte, quindi chi chiama può essere lo "joiner" — in
 * quel caso non pubblica alcun invito e l'altro non si accorgerebbe di nulla.
 * Lo squillo è quindi un messaggio a sé, pubblicato sempre sulla stanza
 * `offer` (quella che il contatto ascolta), e FIRMATO: senza firma chiunque
 * conosca la nostra chiave ECDH pubblica potrebbe farci squillare a vuoto.
 */
export const RING_PREFIX = 'UCR1.';
const RING_DOMAIN = 'urielchat-ring-v1:';
const RING_MAX_AGE_MS = 2 * 60 * 1000;
const RING_COOLDOWN_MS = 20000;   // squillo + invito della stessa chiamata: una sola notifica
const REFRESH_SUB_TIMEOUT_MS = 20000;   // un'iscrizione appesa non deve bloccare i rinnovi
const RING_LEN = 8 + 16 + 65 + 65 + 64;   // ts, nonce, pk, ecdhPub, firma

export function isRing(code) {
  return typeof code === 'string' && code.startsWith(RING_PREFIX);
}

function ringSignedData(roomId, tsBytes, nonce, pk, ecdhPub) {
  return concat(enc.encode(RING_DOMAIN + roomId), tsBytes, nonce, pk, ecdhPub);
}

/** Costruisce lo squillo firmato da inviare al contatto. */
export async function makeRing(identity, roomId) {
  const tsBytes = new Uint8Array(8);
  new DataView(tsBytes.buffer).setFloat64(0, Date.now(), false);
  const nonce = new Uint8Array(16);
  crypto.getRandomValues(nonce);
  const pk = identity.ecdsaPubRaw;
  const ecdhPub = identity.ecdhPubRaw;
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, identity.ecdsaPriv,
    ringSignedData(roomId, tsBytes, nonce, pk, ecdhPub)));
  return RING_PREFIX + toB64url(concat(tsBytes, nonce, pk, ecdhPub, sig));
}

/**
 * Verifica che lo squillo sia autentico, fresco e del contatto atteso.
 * Lancia (e il chiamante ignora) in ogni altro caso.
 */
export async function verifyRing(contact, roomId, code, { seen, now = Date.now() } = {}) {
  if (!isRing(code)) throw new Error('non è uno squillo');
  const bytes = fromB64url(code.slice(RING_PREFIX.length));
  if (bytes.length !== RING_LEN) throw new Error('squillo malformato');

  const tsBytes = bytes.slice(0, 8);
  const nonce = bytes.slice(8, 24);
  const pk = bytes.slice(24, 89);
  const ecdhPub = bytes.slice(89, 154);
  const sig = bytes.slice(154, 218);
  if (pk[0] !== 0x04 || ecdhPub[0] !== 0x04) throw new Error('chiavi non valide');

  const ts = new DataView(tsBytes.buffer, tsBytes.byteOffset, 8).getFloat64(0, false);
  if (!Number.isFinite(ts) || Math.abs(now - ts) > RING_MAX_AGE_MS) {
    throw new Error('squillo scaduto');
  }
  if (await fingerprintOf(pk, ecdhPub) !== contact.fingerprint) {
    throw new Error('squillo di un altro dispositivo');
  }
  const key = await crypto.subtle.importKey(
    'raw', pk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' }, key, sig,
    ringSignedData(roomId, tsBytes, nonce, pk, ecdhPub));
  if (!ok) throw new Error('firma dello squillo non valida');

  if (seen) {
    const id = toHex(nonce);
    if (seen.has(id)) throw new Error('squillo già ricevuto');
    seen.add(id);
    if (seen.size > 1000) seen.delete(seen.values().next().value);   // tetto di memoria
  }
  return true;
}

const epochOf = (ms) => Math.floor(ms / ROOM_EPOCH_MS);

/** Attende un'iscrizione entro `ms`; se arriva dopo, la annulla. */
function withTimeout(subscription, ms) {
  return new Promise((resolve, reject) => {
    let late = false;
    const timer = setTimeout(() => { late = true; reject(new Error('iscrizione scaduta')); }, ms);
    if (typeof timer.unref === 'function') timer.unref();
    subscription.then(
      (off) => {
        clearTimeout(timer);
        if (late) { try { off?.(); } catch { /* già chiusa */ } } else resolve(off);
      },
      (err) => { clearTimeout(timer); reject(err); },
    );
  });
}

export class RingListener {
  /**
   * @param {object} p
   * @param {object} p.transport transport già creato (bus pubblico o relay)
   * @param {object} p.identity  la mia identità
   * @param {(contact:object, meta:object)=>void} p.onCall squillo da mostrare
   */
  constructor({ transport, identity, onCall }) {
    this.transport = transport;
    this.identity = identity;
    this.onCall = onCall;
    this.subs = new Map();   // fingerprint -> { contact, rooms, epoch, seen… }
    this.stopped = false;
    this.refreshing = false;
  }

  /** Numero di contatti attualmente in ascolto (diagnostica/watchdog). */
  get size() { return this.subs.size; }

  /** Allinea le iscrizioni all'elenco dei contatti (idempotente). */
  async setContacts(contacts) {
    if (this.stopped) return;
    const wanted = (contacts || []).filter((c) => c?.fingerprint && c?.ecdhPub);
    for (const fp of [...this.subs.keys()]) {
      if (!wanted.some((c) => c.fingerprint === fp)) this._remove(fp);
    }
    for (const contact of wanted) {
      if (this.subs.has(contact.fingerprint)) continue;
      await this._add(contact);
    }
  }

  /** Attiva lo squillo per i contatti eventualmente aggiunti dopo. */
  async add(contact) {
    if (this.stopped || !contact?.fingerprint || !contact?.ecdhPub) return;
    if (this.subs.has(contact.fingerprint)) return;
    await this._add(contact);
  }

  async _add(contact) {
    const now = Date.now();
    const rooms = await deriveSecretCallRooms(this.identity, contact, now);
    const seen = new Set();        // buste già viste
    const ringSeen = new Set();    // squilli già visti
    const state = { contact, seen, ringSeen, rooms: new Map(), epoch: epochOf(now), lastRingAt: 0 };
    this.subs.set(contact.fingerprint, state);
    try {
      for (const room of rooms.listenOffers) {
        state.rooms.set(room, await this._listen(room, state));
      }
    } catch {
      this._remove(contact.fingerprint);   // niente trasporto: nessuno squillo
    }
  }

  _listen(room, state) {
    return this.transport.subscribe(room, (envelope) => {
      this._onEnvelope(room, envelope, state).catch(() => { /* busta ostile */ });
    });
  }

  /**
   * Segue la rotazione oraria delle stanze. Va chiamato periodicamente: senza,
   * dopo 1-2 ore ad app aperta chi chiama pubblica in stanze che nessuno ascolta
   * più, mentre il canale risulta perfettamente sano.
   * Prima si aprono le stanze nuove e solo dopo si lasciano le vecchie, quindi non
   * c'è un istante di sordità; se la rete manca si riprova alla chiamata dopo.
   */
  async refreshEpoch(now = Date.now()) {
    if (this.stopped || this.refreshing) return;
    this.refreshing = true;
    try {
      for (const state of [...this.subs.values()]) {
        if (state.epoch !== epochOf(now)) await this._refreshState(state, now);
      }
    } finally {
      this.refreshing = false;
    }
  }

  async _refreshState(state, now) {
    const { listenOffers } = await deriveSecretCallRooms(this.identity, state.contact, now);
    const active = () => !this.stopped && this.subs.get(state.contact.fingerprint) === state;
    for (const room of listenOffers) {
      if (!active()) return;
      if (state.rooms.has(room)) continue;
      let off;
      try {
        off = await withTimeout(this._listen(room, state), REFRESH_SUB_TIMEOUT_MS);
      } catch {
        return;   // epoch invariata: si ritenta al prossimo giro
      }
      if (!active()) { try { off?.(); } catch { /* già chiusa */ } return; }
      state.rooms.set(room, off);
    }
    for (const [room, off] of [...state.rooms]) {
      if (listenOffers.includes(room)) continue;
      state.rooms.delete(room);
      try { off?.(); } catch { /* già chiusa */ }
    }
    state.epoch = epochOf(now);
  }

  async _onEnvelope(roomId, envelope, state) {
    if (this.stopped) return;
    let code;
    try {
      ({ code } = await openEnvelope(this.identity, roomId, envelope, {
        seen: state.seen,
        expectedPeerEcdhPubHex: state.contact.ecdhPub,
      }));
    } catch {
      return;   // non per me, replay, manomessa, non autenticata o scaduta
    }

    // 1) squillo esplicito: vale in ENTRAMBI i ruoli (host o joiner)
    if (isRing(code)) {
      try {
        await verifyRing(state.contact, roomId, code, { seen: state.ringSeen });
      } catch {
        return;
      }
      this._emit(state, state.contact.alias);
      return;
    }

    // 2) invito del contatto: firma ECDSA + fingerprint verificati prima di squillare
    if (!code.startsWith(INVITE_PREFIX)) return;
    let payload;
    try {
      payload = await decodePayload(code);
    } catch {
      return;
    }
    let fingerprint;
    try {
      fingerprint = await fingerprintOf(payload.pk, payload.ecdhPub);
    } catch {
      return;
    }
    if (fingerprint !== state.contact.fingerprint) return;   // esclude eco e terzi
    if (!(await verifyInviteSignature(payload))) return;
    this._emit(state, state.contact.alias);
  }

  /** Uno squillo per contatto a breve distanza: squillo + invito non raddoppiano. */
  _emit(state, alias) {
    const now = Date.now();
    if (now - state.lastRingAt < RING_COOLDOWN_MS) return;
    state.lastRingAt = now;
    this.onCall(state.contact, { alias });
  }

  _remove(fingerprint) {
    const state = this.subs.get(fingerprint);
    if (state) {
      for (const u of state.rooms.values()) { try { u?.(); } catch { /* già chiusa */ } }
    }
    this.subs.delete(fingerprint);
  }

  stop() {
    this.stopped = true;
    for (const fp of [...this.subs.keys()]) this._remove(fp);
  }
}
