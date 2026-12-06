/**
 * UrielChat — client rendezvous (modalità remota opzionale).
 *
 * Il Worker relay è un "burattinaio muto": due dispositivi si incontrano
 * nella stessa stanza e si passano i blob dell'handshake WebRTC. Il relay
 * NON vede mai i messaggi: dopo l'handshake tutto scorre diretto P2P.
 *
 * API del worker (deploy autonomo, vedi worker/src/relay.mjs):
 *   POST /room            -> { id }  crea stanza con id casuale
 *   POST /room/:id        -> { id }  crea/riusa stanza con id scelto dal client
 *   GET  /room/:id/poll?after=N -> { blob, index } oppure 204
 *   POST /room/:id/push   -> { ok }  deposita un blob per l'altro partecipante
 * I blob scadono dopo 10 minuti; massimo 8 blob per stanza.
 *
 * Contatti fidati: l'id stanza è DERIVATO dalle due impronte (deriveRoomId),
 * così due dispositivi che si sono già scambiati il QR una volta sola possono
 * ritrovarsi senza alcun nuovo scambio manuale. Il relay resta opaco: non
 * aggiunge fiducia, l'identità è verificata crittograficamente dall'app.
 */

import { enc, fromHex, toHex } from '../crypto/util.js';
import { hkdf } from '../crypto/session.js';

const POLL_INTERVAL = 1200;     // ms tra un poll e l'altro (rientra nel rate limit del relay)
const ROOM_DOMAIN = 'urielchat-room-v1:';
const CLOCK_SKEW_MS = 60000;    // tolleranza orologio relay/client nel filtrare i blob vecchi
export const ROOM_EPOCH_MS = 3600 * 1000; // rotazione oraria delle stanze segrete

/**
 * Id stanza deterministico: SHA-256 delle due impronte ordinate, troncato a
 * 128 bit (32 cifre esadecimali, il formato atteso dal worker).
 * Ordinare le impronte garantisce che A e B calcolino lo stesso id.
 * `tag` (opzionale) separa i due sensi di una chiamata (offerta / risposta).
 */
export async function deriveRoomId(fpA, fpB, tag = '') {
  const a = String(fpA || '').toLowerCase();
  const b = String(fpB || '').toLowerCase();
  if (!/^[0-9a-f]{16,128}$/.test(a) || !/^[0-9a-f]{16,128}$/.test(b)) {
    throw new Error('impronta non valida');
  }
  if (a === b) throw new Error('impronte identiche');
  if (!/^[a-z0-9-]{0,10}$/.test(tag)) throw new Error('tag stanza non valido');
  const [x, y] = [a, b].sort();
  const material = ROOM_DOMAIN + x + ':' + y + (tag ? ':' + tag : '');
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(material));
  return toHex(new Uint8Array(digest)).slice(0, 32);
}

/**
 * Le due stanze di una chiamata tra contatti fidati: `offer` (chi ha
 * l'impronta minore vi deposita l'offerta SDP) e `answer` (l'altro vi deposita
 * la risposta). Due stanze separate evitano che un lato rilegga il proprio blob.
 */
export async function deriveCallRooms(fpA, fpB) {
  return {
    offer: await deriveRoomId(fpA, fpB, 'offer'),
    answer: await deriveRoomId(fpA, fpB, 'answer'),
  };
}

/**
 * Stanze segrete con rotazione temporale derivate da ECDH(miaPriv, peerPub):
 * nessun osservatore che conosca solo i fingerprint pubblici può derivare o
 * tracciare le stanze nel tempo. Ritorna anche le finestre adiacenti (epoch ± 1)
 * per tollerare clock skew o cambi di ora durante la chiamata.
 */
export async function deriveSecretCallRooms(identity, contact, nowMs = Date.now()) {
  if (!identity?.ecdhPriv || !contact?.ecdhPub) {
    return deriveCallRooms(identity.fingerprint, contact.fingerprint).then((r) => ({
      ...r,
      listenOffers: [r.offer],
      listenAnswers: [r.answer],
    }));
  }
  const peerKey = await crypto.subtle.importKey(
    'raw', fromHex(String(contact.ecdhPub)), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const z = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerKey }, identity.ecdhPriv, 256));
  const salt = enc.encode('urielchat-room-v2');
  const epoch = Math.floor(nowMs / ROOM_EPOCH_MS);
  const roomFor = async (ep, tag) =>
    toHex(await hkdf(z, salt, enc.encode(ep + ':' + tag), 16));
  try {
    const [oPrev, oCur, oNext, aPrev, aCur, aNext] = await Promise.all([
      roomFor(epoch - 1, 'offer'),
      roomFor(epoch, 'offer'),
      roomFor(epoch + 1, 'offer'),
      roomFor(epoch - 1, 'answer'),
      roomFor(epoch, 'answer'),
      roomFor(epoch + 1, 'answer'),
    ]);
    return {
      offer: oCur,
      answer: aCur,
      listenOffers: [oPrev, oCur, oNext],
      listenAnswers: [aPrev, aCur, aNext],
    };
  } finally {
    z.fill(0);
  }
}

/** Ruolo deterministico: chi ha l'impronta "minore" fa da host (crea l'offerta). */
export function isHostRole(myFingerprint, peerFingerprint) {
  return String(myFingerprint).toLowerCase() < String(peerFingerprint).toLowerCase();
}

export class RendezvousClient {
  constructor(baseUrl) {
    if (typeof baseUrl !== 'string' || !/^https:\/\/./i.test(baseUrl)) {
      throw new Error('URL relay non valido (deve essere https)');
    }
    this.base = baseUrl.replace(/\/+$/, '');
    this.closed = false;
  }

  /** crea una stanza casuale e ritorna l'id */
  async createRoom() {
    const res = await fetch(this.base + '/room', { method: 'POST' });
    if (!res.ok) throw new Error('relay non raggiungibile (' + res.status + ')');
    const data = await res.json();
    if (!data || !/^[a-f0-9]{32}$/.test(String(data.id))) {
      throw new Error('risposta relay non valida');
    }
    return data.id;
  }

  /** crea (o riusa) una stanza con id noto: base del richiamo senza QR */
  async ensureRoom(roomId) {
    if (!/^[a-f0-9]{32}$/.test(String(roomId))) throw new Error('id stanza non valido');
    const res = await fetch(this.base + '/room/' + roomId, { method: 'POST' });
    if (!res.ok) throw new Error('relay non raggiungibile (' + res.status + ')');
    const data = await res.json();
    if (!data || data.id !== roomId) throw new Error('risposta relay non valida');
    return roomId;
  }

  /**
   * Svuota la stanza. La stanza dei contatti fidati è riusata tra chiamate:
   * chi deposita la ripulisce prima, così l'altro lato non rilegge un blob
   * della chiamata precedente (che farebbe fallire l'handshake).
   */
  async clearRoom(roomId) {
    if (!/^[a-f0-9]{32}$/.test(String(roomId))) throw new Error('id stanza non valido');
    const res = await fetch(this.base + '/room/' + roomId + '/clear', { method: 'POST' });
    if (!res.ok) throw new Error('clear fallito (' + res.status + ')');
  }

  /** invia un blob alla stanza */
  async push(roomId, blob) {
    if (typeof blob !== 'string' || blob.length > 64 * 1024) {
      throw new Error('blob troppo grande');
    }
    const res = await fetch(this.base + '/room/' + encodeURIComponent(roomId) + '/push', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ blob }),
    });
    if (!res.ok) throw new Error('push fallito (' + res.status + ')');
  }

  /**
   * Un singolo poll: ritorna { blob, index } o null (204 = niente di nuovo).
   * `after` è l'ultimo indice già letto: senza di esso il relay rimanderebbe
   * sempre il primo blob (consegna duplicata).
   */
  async pollAfter(roomId, after) {
    const url = this.base + '/room/' + encodeURIComponent(roomId)
      + '/poll?after=' + encodeURIComponent(String(after));
    const res = await fetch(url);
    if (res.status === 204) return null;
    if (!res.ok) throw new Error('poll fallito (' + res.status + ')');
    const data = await res.json();
    // stanza ricreata dal relay (numerazione ripartita): il cursore va azzerato
    if (data?.reset === true) return { reset: true };
    if (!data || typeof data.blob !== 'string' || !Number.isInteger(data.index)) return null;
    return data;
  }

  /**
   * Attende il primo blob che soddisfa `accept(blob, meta) -> boolean`.
   * `sinceMs`: ignora i blob depositati prima di quell'istante (con tolleranza
   * per lo skew dell'orologio), così una stanza riusata non ripropone l'handshake
   * della chiamata precedente. Rispetta il timeout.
   */
  async waitForBlob(roomId, accept, { timeoutMs = 120000, onTick, sinceMs = 0 } = {}) {
    const deadline = Date.now() + timeoutMs;
    const floor = sinceMs ? sinceMs - CLOCK_SKEW_MS : 0;
    let last = -1;
    while (!this.closed && Date.now() < deadline) {
      try {
        const data = await this.pollAfter(roomId, last);
        if (data?.reset) { last = -1; continue; }
        if (data) {
          last = data.index;
          const fresh = !floor || typeof data.t !== 'number' || data.t >= floor;
          if (fresh && accept(data.blob, data)) return data.blob;
        }
      } catch {
        // rete storta: ignora e riprova fino alla scadenza
      }
      if (onTick) onTick(Math.max(0, Math.round((deadline - Date.now()) / 1000)));
      await new Promise((r) => setTimeout(r, POLL_INTERVAL));
    }
    if (this.closed) throw new Error('annullato');
    throw new Error('nessuna risposta dal contatto (timeout)');
  }

  /** polling "a callback" (ogni blob una sola volta). Ritorna la fn di stop. */
  poll(roomId, onBlob) {
    let stop = false;
    let last = -1;
    (async () => {
      while (!stop && !this.closed) {
        try {
          const data = await this.pollAfter(roomId, last);
          if (data?.reset) { last = -1; continue; }
          if (data) { last = data.index; onBlob(data.blob); continue; }
        } catch {
          // pausa e riprova
        }
        await new Promise((r) => setTimeout(r, POLL_INTERVAL));
      }
    })();
    return () => { stop = true; };
  }

  close() { this.closed = true; }
}

