/**
 * UrielChat — orchestrazione connessione.
 *
 * Collega il livello WebRTC (channel.js) con la crittografia (crypto/*)
 * e con il signaling (QR unico UC2 o rendezvous). Due flussi:
 *   - hostConnection(): crea offerta, espone invito, accetta risposta
 *   - joinConnection(): riceve invito, crea risposta, apre il canale
 *
 * REGOLA CRITICA (bug storico): il listener `datachannel` va attaccato PRIMA
 * di qualsiasi await. Su rete locale il canale remoto può arrivare mentre
 * stiamo ancora mostrando il QR: se il listener arriva dopo, l'evento è perso
 * e chi si collega resta bloccato per sempre sulla schermata del codice.
 *
 * Messaggi E2E sul DataChannel:
 *   { t: 'msg', n, ct }   messaggio cifrato (frame di session.js)
 *   { t: 'bye' }          chiusura pulita
 * L'alias del peer viaggia dentro il codice (dati pubblici, firmato).
 */

import {
  createPeer, waitIceGathering, waitChannelOpen,
} from './channel.js';
import {
  encodePayload, decodePayload, fingerprintOf, dtlsFingerprintFromSdp, verifyInviteSignature,
  makeWssOnlySdp,
} from './invite.js';
import { WssChannel, deriveWssChatRoomId, isWebRtcAvailable } from './wss-channel.js';
import { makeHandshake, finishHandshake } from '../crypto/session.js';
import { signPayload } from '../crypto/identity.js';
import { toHex } from '../crypto/util.js';

/**
 * TEMPO DI ATTESA PER LO SCAMBIO MANUALE.
 *
 * Il flusso copia/incolla richiede tempo UMANO: copiare il codice, inviarlo
 * al contatto e farlo incollare. Misurato sul campo: la PeerConnection resta
 * viva in attesa ben oltre 150 secondi, quindi il vero difetto era il timer
 * troppo corto, non la rete.
 *
 *  - SESSION_TTL: da quando si mostra il codice a quando il contatto incolla.
 *  - CHANNEL_TIMEOUT: da quando la risposta viene applicata a quando il canale
 *    dati si apre (se non si apre entro pochi secondi e un problema di rete).
 */
const SESSION_TTL = 20 * 60 * 1000;   // 20 minuti per compilare e incollare il codice

/** Errore con flag `expired`: distingue "tempo scaduto" da "rete KO". */
function timedOut(msg) {
  const err = new Error(msg);
  err.expired = true;
  return err;
}


const CHANNEL_TIMEOUT = 30000;   // ms per l'arrivo del DataChannel remoto

// Con STUN il candidato srflx può arrivare dopo 2-3 s su rete mobile: senza
// trickle ICE, se non è nel codice la connessione fuori dalla LAN fallisce.
const ICE_GATHER_STUN_MS = 6000;

/**
 * Riassunto leggibile dello stato ICE, aggiunto agli errori di collegamento:
 * dice subito se mancavano i candidati di uno dei due lati (es. codice senza
 * indirizzi) o se i dispositivi semplicemente non si raggiungono.
 */
function iceDiagnosis(pc) {
  const kinds = (sdp) => {
    const out = {};
    for (const l of String(sdp || '').split(/\r?\n/)) {
      const m = l.match(/^a=candidate:\S+ \d+ \S+ \d+ (\S+) \d+ typ (\w+)/);
      if (!m) continue;
      const k = m[1].endsWith('.local') ? 'mdns' : m[2];
      out[k] = (out[k] || 0) + 1;
    }
    const s = Object.entries(out).map(([k, n]) => n + ' ' + k).join(', ');
    return s || 'nessuno';
  };
  return '[diagnosi — ICE: ' + pc.iceConnectionState + '; candidati tuoi: '
    + kinds(pc.localDescription?.sdp) + '; del contatto: ' + kinds(pc.remoteDescription?.sdp) + ']';
}

/** Rifiuta se la connessione ICE muore: niente attese infinite e silenziose. */
function watchIceFailure(pc, reject, timeoutMs = SESSION_TTL, { failOnIceFailed = true } = {}) {
  const timer = setTimeout(() => {
    cleanup();
    reject(timedOut('tempo scaduto: nessuno ha incollato il codice entro '
      + Math.round(timeoutMs / 60000) + ' minuti. Rigenera il codice e riprova.'));
  }, timeoutMs);
  const onChange = () => {
    const s = pc.iceConnectionState;
    if (s === 'failed' && failOnIceFailed) {
      cleanup();
      reject(new Error('collegamento fallito: i due dispositivi non si raggiungono '
        + '(serve STUN/TURN o la stessa rete locale)'));
    } else if (s === 'closed') {
      cleanup();
      const err = new Error('collegamento interrotto');
      err.closed = true;
      reject(err);
    }
    // 'disconnected' (e 'failed' prima che arrivi la risposta su iOS) è
    // transiente: in attesa della risposta remota non va trattato come guasto.
  };
  function cleanup() {
    clearTimeout(timer);
    pc.removeEventListener('iceconnectionstatechange', onChange);
  }
  pc.addEventListener('iceconnectionstatechange', onChange);
  return cleanup;
}

/**
 * HOST: crea la peer connection + offerta + codice invito (UN solo QR),
 * oppure canale solo WSS (Tor / no-WebRTC).
 * Ritorna { pc, channel, wssOnly, invite, waitTimeoutMs, cancel(), complete(answerText) }.
 */
export async function hostConnection(identity, {
  useStun = false, iceServers = null, relayOnly = false,
  wssOnly = false, wssTransportFactory = null, waitTimeoutMs = SESSION_TTL,
} = {}) {
  const forceWss = Boolean(wssOnly || !isWebRtcAvailable());

  if (forceWss) {
    if (typeof wssTransportFactory !== 'function') {
      throw new Error('trasporto WSS non configurato');
    }
    const hs = await makeHandshake(identity);
    const offerNonceHex = toHex(crypto.getRandomValues(new Uint8Array(32)));
    const sdp = makeWssOnlySdp(offerNonceHex, 'offer');
    const invite = await encodePayload('I', {
      ecdhPub: hs.ecdhPubRaw,
      ephPub: hs.ephPubRaw,
      signFn: (data) => signPayload(identity, data),
      pk: identity.ecdsaPubRaw,
      dtlsFpHex: offerNonceHex,
      alias: identity.alias,
      sdp,
    });

    let closed = false;
    let used = false;
    let activeWss = null;
    const expiry = setTimeout(() => {
      closed = true;
      try { activeWss?.close(); } catch {}
    }, waitTimeoutMs);
    if (typeof expiry.unref === 'function') expiry.unref();

    return {
      pc: null,
      channel: null,
      wssOnly: true,
      invite,
      waitTimeoutMs,
      cancel() {
        closed = true;
        clearTimeout(expiry);
        try { activeWss?.close(); } catch {}
      },
      async complete(answerText) {
        if (closed) {
          throw new Error('questa sessione è stata chiusa: premi "Ospita" per generare un codice nuovo');
        }
        if (used) {
          throw new Error('questo codice è già stato usato: premi "Ospita" per generarne uno nuovo '
            + 'e fallo rispondere di nuovo dal contatto');
        }
        const ans = await decodePayload(answerText);
        if (ans.kind !== 'A') throw new Error('attesa una risposta UC3A., ricevuto un invito');

        const peerFingerprint = await fingerprintOf(ans.pk, ans.ecdhPub);
        if (peerFingerprint === identity.fingerprint) {
          throw new Error('risposta con la propria identità (reflection)');
        }
        if (!(await verifyInviteSignature(ans))) {
          throw new Error('firma o scadenza risposta non valida');
        }

        const session = await finishHandshake(
          identity, hs,
          { ecdhPub: ans.ecdhPub, ephPub: ans.ephPub, sig: ans.sig, signedData: ans.signedData },
          ans.pk, peerFingerprint, true);

        used = true;
        clearTimeout(expiry);
        const roomId = await deriveWssChatRoomId(offerNonceHex, ans.dtlsFpHex);
        activeWss = new WssChannel({ roomId, transport: wssTransportFactory() });
        await activeWss.connect();
        await waitChannelOpen(activeWss, CHANNEL_TIMEOUT);
        return {
          pc: null,
          session,
          channel: activeWss,
          peerAlias: ans.alias,
          peerFingerprint,
          peerPubKey: ans.pk,
          peerEcdhPubHex: toHex(ans.ecdhPub),
        };
      },
    };
  }

  const pc = createPeer({ useStun, iceServers, relayOnly });
  const channel = pc.createDataChannel('urielchat', { ordered: true });
  const hs = await makeHandshake(identity);
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  await waitIceGathering(pc, useStun ? ICE_GATHER_STUN_MS : undefined);

  let activeWss = null;
  let wssCancelled = false;
  const expiry = setTimeout(() => {
    try { pc.close(); } catch { /* già chiusa */ }
  }, waitTimeoutMs);
  if (typeof expiry.unref === 'function') expiry.unref();

  const sdp = pc.localDescription.sdp;
  const offerFpHex = dtlsFingerprintFromSdp(sdp);
  const invite = await encodePayload('I', {
    ecdhPub: hs.ecdhPubRaw,
    ephPub: hs.ephPubRaw,
    signFn: (data) => signPayload(identity, data),
    pk: identity.ecdsaPubRaw,
    dtlsFpHex: offerFpHex,
    alias: identity.alias,
    sdp,
  });

  return {
    pc,
    channel,
    wssOnly: false,
    invite,
    waitTimeoutMs,
    cancel() {
      wssCancelled = true;
      clearTimeout(expiry);
      try { activeWss?.close(); } catch {}
      try { pc.close(); } catch { /* già chiusa */ }
    },
    /** accetta la RISPOSTA (UC3A.) e apre la chat */
    async complete(answerText) {
      if (pc.signalingState === 'closed' || wssCancelled) {
        throw new Error('questa sessione è stata chiusa: premi "Ospita" per generare un codice nuovo');
      }
      if (pc.signalingState !== 'have-local-offer') {
        throw new Error('questo codice è già stato usato: premi "Ospita" per generarne uno nuovo '
          + 'e fallo rispondere di nuovo dal contatto');
      }
      const ans = await decodePayload(answerText);
      if (ans.kind !== 'A') throw new Error('attesa una risposta UC3A., ricevuto un invito');

      const peerFingerprint = await fingerprintOf(ans.pk, ans.ecdhPub);
      if (peerFingerprint === identity.fingerprint) {
        throw new Error('risposta con la propria identità (reflection)');
      }
      if (!(await verifyInviteSignature(ans))) {
        throw new Error('firma o scadenza risposta non valida');
      }

      const session = await finishHandshake(
        identity, hs,
        { ecdhPub: ans.ecdhPub, ephPub: ans.ephPub, sig: ans.sig, signedData: ans.signedData },
        ans.pk, peerFingerprint, true);

      clearTimeout(expiry);
      if (ans.wssOnly) {
        if (typeof wssTransportFactory !== 'function') {
          throw new Error('trasporto WSS non configurato');
        }
        try { pc.close(); } catch {}
        const roomId = await deriveWssChatRoomId(offerFpHex, ans.dtlsFpHex);
        activeWss = new WssChannel({ roomId, transport: wssTransportFactory() });
        await activeWss.connect();
        await waitChannelOpen(activeWss, CHANNEL_TIMEOUT);
        return {
          pc: null,
          session,
          channel: activeWss,
          peerAlias: ans.alias,
          peerFingerprint,
          peerPubKey: ans.pk,
          peerEcdhPubHex: toHex(ans.ecdhPub),
        };
      }

      await pc.setRemoteDescription({ type: 'answer', sdp: ans.sdp });

      try {
        await waitChannelOpen(channel, CHANNEL_TIMEOUT);
      } catch (err) {
        err.message += ' ' + iceDiagnosis(pc);
        throw err;
      }
      return {
        pc,
        session, channel,
        peerAlias: ans.alias,
        peerFingerprint,
        peerPubKey: ans.pk,
        peerEcdhPubHex: toHex(ans.ecdhPub),
      };
    },
  };
}

/**
 * JOIN: legge l'invito dell'host (UC3I.), crea la risposta.
 */
export async function joinConnection(identity, inviteText, {
  useStun = false, iceServers = null, relayOnly = false,
  wssOnly = false, wssTransportFactory = null,
} = {}) {
  const off = await decodePayload(inviteText);
  if (off.kind !== 'I') throw new Error('atteso un invito UC3I., ricevuto una risposta');

  const peerFingerprint = await fingerprintOf(off.pk, off.ecdhPub);
  if (peerFingerprint === identity.fingerprint) {
    throw new Error('invito con la propria identità (reflection)');
  }
  if (!(await verifyInviteSignature(off))) {
    throw new Error('firma o scadenza invito non valida');
  }
  const hs = await makeHandshake(identity);
  const session = await finishHandshake(
    identity, hs,
    { ecdhPub: off.ecdhPub, ephPub: off.ephPub, sig: off.sig, signedData: off.signedData },
    off.pk, peerFingerprint, false);

  const useWss = Boolean(wssOnly || off.wssOnly || !isWebRtcAvailable());
  if (useWss) {
    if (typeof wssTransportFactory !== 'function') {
      throw new Error('trasporto WSS non configurato');
    }
    const answerNonceHex = toHex(crypto.getRandomValues(new Uint8Array(32)));
    const answerSdp = makeWssOnlySdp(answerNonceHex, 'answer');
    const answerInvite = await encodePayload('A', {
      ecdhPub: hs.ecdhPubRaw,
      ephPub: hs.ephPubRaw,
      signFn: (data) => signPayload(identity, data),
      pk: identity.ecdsaPubRaw,
      dtlsFpHex: answerNonceHex,
      alias: identity.alias,
      sdp: answerSdp,
    });

    const roomId = await deriveWssChatRoomId(off.dtlsFpHex, answerNonceHex);
    const wssCh = new WssChannel({ roomId, transport: wssTransportFactory() });
    const connectPromise = wssCh.connect();
    connectPromise.catch(() => {});

    return {
      pc: null,
      wssOnly: true,
      offerWssOnly: Boolean(off.wssOnly),
      answerInvite,
      peerAlias: off.alias,
      peerFingerprint,
      peerEcdhPubHex: toHex(off.ecdhPub),
      cancel() {
        try { wssCh.close(); } catch {}
      },
      async waitReady() {
        await connectPromise;
        await waitChannelOpen(wssCh, SESSION_TTL);
        return {
          pc: null,
          session,
          channel: wssCh,
          peerAlias: off.alias,
          peerFingerprint,
          peerPubKey: off.pk,
          peerEcdhPubHex: toHex(off.ecdhPub),
        };
      },
    };
  }

  const pc = createPeer({ useStun, iceServers, relayOnly });

  // --- listener immediato: nessun await prima di questa riga ---
  let unwatchIce = null;
  let abortChannel = () => {};
  const channelPromise = new Promise((resolve, reject) => {
    // pc.close() locale NON emette iceconnectionstatechange: senza questo
    // l'attesa abbandonata restava appesa fino a SESSION_TTL (20 minuti)
    abortChannel = (err) => { clearTimeout(timer); if (unwatchIce) unwatchIce(); reject(err); };
    const timer = setTimeout(() => {
      reject(new Error('timeout: il canale dati non si è aperto. '
        + 'Controlla che il contatto abbia incollato la tua risposta '
        + '(oppure riprova con un codice nuovo).'));
    }, SESSION_TTL);
    if (typeof timer.unref === 'function') timer.unref();
    unwatchIce = watchIceFailure(pc, (err) => { clearTimeout(timer); reject(err); }, SESSION_TTL, { failOnIceFailed: false });
    pc.addEventListener('datachannel', (ev) => {
      clearTimeout(timer);
      if (unwatchIce) unwatchIce();
      resolve(ev.channel);
    }, { once: true });
  });
  // evita "unhandled rejection" se l'utente abbandona prima del tempo
  channelPromise.catch(() => {});

  await pc.setRemoteDescription({ type: 'offer', sdp: off.sdp });
  const answer = await pc.createAnswer();
  await pc.setLocalDescription(answer);
  await waitIceGathering(pc, useStun ? ICE_GATHER_STUN_MS : undefined);

  const answerSdp = pc.localDescription.sdp;
  const answerInvite = await encodePayload('A', {
    ecdhPub: hs.ecdhPubRaw,
    ephPub: hs.ephPubRaw,
    signFn: (data) => signPayload(identity, data),
    pk: identity.ecdsaPubRaw,
    dtlsFpHex: dtlsFingerprintFromSdp(answerSdp),
    alias: identity.alias,
    sdp: answerSdp,
  });

  return {
    pc,
    wssOnly: false,
    offerWssOnly: false,
    answerInvite,
    peerAlias: off.alias,
    peerFingerprint,
    peerEcdhPubHex: toHex(off.ecdhPub),
    /** abbandono dell'attesa: chiude la PC e fa fallire subito waitReady() */
    cancel() {
      abortChannel(new Error('annullato'));
      try { pc.close(); } catch { /* già chiusa */ }
    },
    async waitReady() {
      const channel = await channelPromise;
      await waitChannelOpen(channel, CHANNEL_TIMEOUT);
      return {
        pc,
        session, channel,
        peerAlias: off.alias,
        peerFingerprint,
        peerPubKey: off.pk,
        peerEcdhPubHex: toHex(off.ecdhPub),
      };
    },
  };
}

