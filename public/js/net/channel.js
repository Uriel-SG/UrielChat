/**
 * UrielChat — canale WebRTC P2P.
 *
 * Il codice di handshake è UNO SOLO per direzione (formato UC2 binario +
 * deflate, vedi net/invite.js): niente più QR multipli da leggere in sequenza.
 * Qui restano il disegno del QR e i piccoli helper RTCPeerConnection.
 *
 * Modalità QR: NESSUN server — l'handshake viaggia via fotocamera o
 * copia/incolla. STUN facoltativo (default OFF).
 */

import { qrcode } from '../vendor/qrcode.js';

/* ---------- QR ---------- */

/**
 * Disegna un QR su canvas.
 *
 * DETTAGLIO CHE CONTA: un codice UC2 (~600 caratteri) produce un QR molto denso
 * (~117 moduli). Con un canvas fisso 200x200 ogni modulo scendeva sotto 1 px:
 * illeggibile dalla fotocamera. Qui il backing store è calcolato dal numero di
 * moduli (≥4 px per modulo + quiet zone) e punta a ~900 px, così su display
 * retina il QR resta nitido; il CSS ne limita la dimensione VISIVA.
 */
export function drawQr(canvas, text, dark = '#000', light = '#fff') {
  const qr = qrcode(0, 'L');           // typeNumber 0 = adattivo, correzione L = massima capacità
  qr.addData(text, 'Byte');
  qr.make();
  const count = qr.getModuleCount();
  const quiet = 2;                     // moduli di quiet zone (richiesti dallo standard)
  const pxPerModule = Math.max(4, Math.round(900 / (count + quiet * 2)));
  const size = (count + quiet * 2) * pxPerModule;

  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = light;
  ctx.fillRect(0, 0, size, size);
  ctx.fillStyle = dark;
  for (let r = 0; r < count; r++) {
    for (let c = 0; c < count; c++) {
      if (qr.isDark(r, c)) {
        ctx.fillRect((c + quiet) * pxPerModule, (r + quiet) * pxPerModule, pxPerModule, pxPerModule);
      }
    }
  }
  return { modules: count, pxPerModule, size };
}

/* ---------- RTCPeerConnection helpers ---------- */

const DEFAULT_STUN = [
  { urls: 'stun:stun.cloudflare.com:3478' },
  { urls: 'stun:stun.l.google.com:19302' },
];

/** true se fra i server ICE c'è almeno un relay TURN. */
export function hasTurnServer(iceServers) {
  return (iceServers || []).some((s) => {
    const urls = Array.isArray(s?.urls) ? s.urls : [s?.urls];
    return urls.some((u) => /^turns?:/i.test(String(u || '')));
  });
}

/**
 * Crea una peer connection (STUN/TURN solo se l'utente lo consente).
 * Con `relayOnly` senza alcun TURN si rifiuta: un ripiego diretto esporrebbe
 * proprio l'indirizzo IP che l'utente ha chiesto di nascondere.
 */
export function createPeer(useStunOrOpts = false, customIceServers = null) {
  const opts = typeof useStunOrOpts === 'object' && useStunOrOpts !== null
    ? useStunOrOpts
    : { useStun: Boolean(useStunOrOpts), iceServers: customIceServers };
  let iceServers = [];
  if (Array.isArray(opts.iceServers) && opts.iceServers.length) {
    iceServers = opts.iceServers;
  } else if (opts.useStun) {
    iceServers = DEFAULT_STUN;
  }
  const cfg = { iceServers, iceCandidatePoolSize: 0 };
  if (opts.relayOnly) {
    if (!hasTurnServer(iceServers)) {
      throw new Error('relay TURN non disponibile: collegamento annullato per non esporre il tuo IP');
    }
    cfg.iceTransportPolicy = 'relay';
  }
  return new RTCPeerConnection(cfg);
}

/**
 * Attende che l'ICE gathering produca candidati utili (o timeout).
 * In host-to-host su LAN, i candidati host bastano: chiudiamo presto.
 */
export function waitIceGathering(pc, timeoutMs = 2500) {
  return new Promise((resolve) => {
    if (pc.iceGatheringState === 'complete') return resolve();
    const done = () => { cleanup(); resolve(); };
    const timer = setTimeout(done, timeoutMs);
    function cleanup() {
      clearTimeout(timer);
      pc.removeEventListener('icegatheringstatechange', onChange);
    }
    function onChange() {
      if (pc.iceGatheringState === 'complete') done();
    }
    pc.addEventListener('icegatheringstatechange', onChange);
  });
}

/** Attende l'apertura del DataChannel */
export function waitChannelOpen(channel, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    if (channel.readyState === 'open') return resolve();
    if (channel.readyState === 'closed') return reject(new Error('collegamento interrotto'));
    const timer = setTimeout(() => reject(new Error('timeout connessione: il canale diretto non si è '
      + 'aperto. Il contatto deve restare sulla schermata del codice (senza tornare indietro); '
      + 'se siete su reti diverse attivate STUN nelle Impostazioni')), timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();
    channel.addEventListener('open', () => { clearTimeout(timer); resolve(); }, { once: true });
    channel.addEventListener('error', () => { clearTimeout(timer); reject(new Error('canale in errore')); }, { once: true });
    channel.addEventListener('close', () => { clearTimeout(timer); reject(new Error('collegamento interrotto')); }, { once: true });
  });
}
