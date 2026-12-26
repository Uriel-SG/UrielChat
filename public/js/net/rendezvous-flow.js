/**
 * UrielChat — riconnessione di un contatto salvato, senza QR.
 *
 * IDEA: le due impronte bastano come INDIRIZZO. `deriveCallRooms` produce due
 * stanze deterministiche (offer/answer) note a entrambi; chi ha l'impronta
 * "minore" fa da host. Il trasporto (bus pubblico o relay) porta solo BUSTE
 * CIFRATE (net/envelope.js): né il broker né il relay vedono il codice.
 *
 * PROTOCOLLO:
 *   host   : sottoscrive `answer`, pubblica la sua offerta in `offer`,
 *            attende la risposta, completa l'handshake;
 *   joiner : sottoscrive `offer`, attende l'offerta, produce la risposta,
 *            la pubblica in `answer`, attende che il canale si apra.
 *
 * La fiducia NON dipende dal trasporto: si accetta solo un codice la cui
 * impronta (derivata dai dati firmati) è quella del contatto salvato, e la
 * firma ECDSA dell'handshake è verificata prima di toccare la PeerConnection.
 */

import { hostConnection, joinConnection } from './connect.js';
import { deriveSecretCallRooms, isHostRole } from './rendezvous.js';
import { sealEnvelope, openEnvelope } from './envelope.js';
import { makeRing, isRing } from './ring.js';
import { INVITE_PREFIX, ANSWER_PREFIX, decodePayload, fingerprintOf, verifyInviteSignature } from './invite.js';

export const RENDEZVOUS_TIMEOUT_MS = 120000;   // 2 minuti

/**
 * Ogni quanto si RISIGILLANO squillo e buste. Lo squillo vale ±2 min e la
 * busta ±5 min: ripubblicare per 10 minuti la stessa busta vorrebbe dire che,
 * dopo i primi 2, chi apre l'app (es. svegliato dal push) non la accetta più.
 */
const REFRESH_MS = 60000;

/**
 * Tolleranza sull'orologio fra i due dispositivi. Una RISPOSTA valida nasce
 * dopo il nostro invito: se è più vecchia dell'inizio della chiamata (meno
 * questo margine) è il residuo di una chiamata precedente, rimasto nel relay.
 */
const CLOCK_SKEW_MS = 30000;

/**
 * Dopo il primo codice valido si aspetta un attimo: il relay può consegnare
 * in blocco anche il codice di una chiamata precedente (ancora in memoria) e
 * va scelto il PIÙ RECENTE, non il primo della lista.
 */
const SETTLE_MS = 400;

/**
 * Sceglie il codice della chiamata IN CORSO fra quelli presenti nella stanza.
 *
 * Relay, nodo e Nostr conservano i messaggi per minuti: richiamando lo stesso
 * contatto si ritrova anche l'invito della volta prima, che porta a una
 * connessione morta. Due regole, entrambe senza confrontare orologi diversi:
 *  - chi chiama pubblica lo squillo PRIMA dell'invito (e li risigilla in
 *    quest'ordine), quindi un invito più vecchio del suo ultimo squillo è scaduto;
 *  - un codice che ha già aperto una chat non può aprirne un'altra.
 */
export function createCodePicker({ minTs = 0, used = new Set() } = {}) {
  let lastRing = 0;
  let best = null;
  return {
    /** Squillo del contatto. true se ha reso superato il codice scelto finora. */
    ring(ts) {
      lastRing = Math.max(lastRing, ts);
      if (!best || best.ts >= lastRing) return false;
      best = null;
      return true;
    },
    isCurrent: (code, ts) => ts >= Math.max(minTs, lastRing) && !used.has(code),
    offer(code, ts) {
      if (this.isCurrent(code, ts) && (!best || ts > best.ts)) best = { code, ts };
      return Boolean(best);
    },
    get best() { return best; },
  };
}

const usedCodes = new Set();   // codici che hanno già aperto una chat in questa sessione
function markUsed(code) {
  usedCodes.add(code);
  if (usedCodes.size > 200) usedCodes.delete(usedCodes.values().next().value);
}

/**
 * Ripubblica le mie buste finché non arriva quella del peer.
 *
 * PERCHÉ SERVE: su un bus pub/sub (QoS 0) un messaggio pubblicato quando
 * l'altro non è ancora iscritto va PERSO. Il relay invece conserva i blob,
 * quindi lì `republishMs` è 0. Ripubblicare la STESSA busta è innocuo:
 * l'id casuale la rende un duplicato che il destinatario scarta (anti-replay).
 */
function startRepublish(publishAll, everyMs) {
  if (!everyMs || everyMs <= 0) return () => {};
  const timer = setInterval(publishAll, everyMs);
  if (typeof timer.unref === 'function') timer.unref();
  return () => clearInterval(timer);
}

/**
 * @param {object} p
 * @param {object} p.transport      RendezvousTransport già pronto
 * @param {object} p.identity       la mia identità
 * @param {object} p.contact        { alias, fingerprint, ecdhPub }
 * @param {boolean} p.useStun
 * @param {(secondsLeft:number)=>void} [p.onStatus]
 * @param {()=>boolean} [p.shouldAbort]
 * @returns {Promise<object>} `ready` come da connect.js
 */
export async function reachContact({
  transport, identity, contact, useStun = false, iceServers = null, relayOnly = false,
  wssOnly = false, wssTransportFactory = null,
  onStatus = () => {}, onPc = () => {}, shouldAbort = () => false,
  registerRepublish = () => {},
  timeoutMs = RENDEZVOUS_TIMEOUT_MS,
}) {
  if (!contact?.ecdhPub) {
    throw new Error('questo contatto non ha la chiave di scambio: serve una connessione '
      + 'con QR una volta, poi il richiamo funzionerà da solo');
  }

  const startedAt = Date.now();
  const rooms = await deriveSecretCallRooms(identity, contact, startedAt);
  const iamHost = isHostRole(identity.fingerprint, contact.fingerprint);
  const myRoom = iamHost ? rooms.offer : rooms.answer;
  const peerRooms = iamHost ? rooms.listenAnswers : rooms.listenOffers;

  const seen = new Set();
  let settlePeer;
  let failPeer;
  let failed = null;
  const peerCode = new Promise((resolve, reject) => { settlePeer = resolve; failPeer = reject; });
  peerCode.catch(() => {});
  let abortCall;
  const aborted = new Promise((_, reject) => { abortCall = reject; });
  aborted.catch(() => {});
  const fail = (err) => {
    if (failed) return;
    failed = err;
    failPeer(err);
    abortCall(err);
  };

  const deadline = startedAt + timeoutMs;
  const tick = setInterval(() => {
    if (shouldAbort()) { fail(new Error('annullato')); return; }
    const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
    if (left <= 0) { fail(new Error('nessuna risposta dal contatto (timeout)')); return; }
    onStatus(left);
  }, 1000);
  if (typeof tick.unref === 'function') tick.unref();

  const expectedPrefix = iamHost ? ANSWER_PREFIX : INVITE_PREFIX;
  const expectedKind = iamHost ? 'A' : 'I';
  const retains = !(Number(transport.republishMs) > 0);
  const picker = createCodePicker({
    minTs: iamHost && retains ? startedAt - CLOCK_SKEW_MS : 0,
    used: usedCodes,
  });
  let settleTimer = null;
  const consider = async (code, ts) => {
    if (!iamHost && isRing(code)) {
      if (picker.ring(ts)) { clearTimeout(settleTimer); settleTimer = null; }
      return;
    }
    if (!code.startsWith(expectedPrefix) || !picker.isCurrent(code, ts)) return;
    const payload = await decodePayload(code);
    if (payload.kind !== expectedKind) return;
    if (await fingerprintOf(payload.pk, payload.ecdhPub) !== contact.fingerprint) return;
    if (!(await verifyInviteSignature(payload))) return;
    if (picker.offer(code, ts) && !settleTimer) {
      settleTimer = setTimeout(() => settlePeer(picker.best.code), SETTLE_MS);
    }
  };

  const offs = [];
  try {
    for (const room of peerRooms) {
      const u = await transport.subscribe(room, (envelope) => {
        openEnvelope(identity, room, envelope, {
          seen,
          expectedPeerEcdhPubHex: contact.ecdhPub,
        })
          .then(({ code, ts }) => consider(code, ts))
          .catch(() => {});
      });
      offs.push(u);
    }
  } catch (err) {
    for (const u of offs) { try { u?.(); } catch {} }
    clearInterval(tick);
    throw err;
  }

  const entries = [];
  const publishAll = () => {
    for (const { roomId, payload } of entries) {
      transport.publish(roomId, payload).catch(() => {});
    }
  };
  const refreshAll = async () => {
    for (const e of entries) {
      try { e.payload = await e.make(); } catch {}
    }
    publishAll();
  };
  const addEntry = async (roomId, make) => {
    const entry = { roomId, make, payload: await make() };
    entries.push(entry);
    await transport.publish(roomId, entry.payload);
  };

  registerRepublish(() => { refreshAll().catch(() => {}); });

  let stopRepublish = () => {};
  let refreshTimer = null;
  let peerConn = null;
  const stop = () => {
    clearInterval(tick);
    clearTimeout(settleTimer);
    clearInterval(refreshTimer);
    stopRepublish();
    for (const u of offs) { try { u?.(); } catch {} }
  };
  const republishMs = Number(transport.republishMs) || 0;

  try {
    await addEntry(rooms.offer, async () => sealEnvelope(
      contact.ecdhPub, rooms.offer, await makeRing(identity, rooms.offer), identity));
    stopRepublish = startRepublish(publishAll, republishMs);
    refreshTimer = setInterval(() => { refreshAll().catch(() => {}); }, republishMs > 0 ? REFRESH_MS : 90000);
    if (typeof refreshTimer.unref === 'function') refreshTimer.unref();

    if (iamHost) {
      const conn = await hostConnection(identity, { useStun, iceServers, relayOnly, wssOnly, wssTransportFactory });
      peerConn = conn;
      onPc(conn.pc);
      await addEntry(myRoom, () => sealEnvelope(contact.ecdhPub, myRoom, conn.invite, identity));
      const answerCode = await peerCode;
      const ready = await Promise.race([conn.complete(answerCode), aborted]);
      markUsed(answerCode);
      return ready;
    }
    const offerCode = await peerCode;
    const conn = await joinConnection(identity, offerCode, { useStun, iceServers, relayOnly, wssOnly, wssTransportFactory });
    peerConn = conn;
    onPc(conn.pc);
    await addEntry(myRoom, () => sealEnvelope(contact.ecdhPub, myRoom, conn.answerInvite, identity));
    const ready = await Promise.race([conn.waitReady(), aborted]);
    markUsed(offerCode);
    return ready;
  } catch (err) {
    try { peerConn?.cancel ? peerConn.cancel() : peerConn?.pc?.close?.(); } catch {}
    throw failed || err;
  } finally {
    stop();
  }
}
