/**
 * UrielChat — lettore QR dalla fotocamera.
 *
 * PERCHÉ ESISTE: BarcodeDetector è solo Chromium. Su iOS/Safari e Firefox non
 * esiste, quindi la fotocamera si accendeva ma non leggeva nulla. Qui usiamo
 * BarcodeDetector quando c'è (veloce, nativo) e altrimenti jsQR vendored
 * (Apache-2.0, servito dalla nostra origine: nessun CDN, CSP 'self' intatta).
 *
 * Secondo bug corretto: senza video.play() esplicito iOS/Safari (e alcuni
 * Android) lasciano il <video> NERO anche con i permessi concessi. Qui il
 * play() è sempre atteso, con playsinline/muted per rispettare le policy
 * autoplay dei browser mobili.
 */

import jsQR from './vendor/jsqr.js';

const MAX_SIDE = 1000;     // lato lungo del frame analizzato
                           // (un QR UC2 ha ~117 moduli: sotto ~4 px/modulo la
                           // lettura dal vivo diventa inaffidabile)
const MIN_SIDE = 240;      // sotto questa risoluzione il QR non si legge

let nativeDetector = null;
let nativeChecked = false;

/** BarcodeDetector se il browser lo offre (con formati QR confermati). */
export function nativeQrDetector() {
  if (nativeChecked) return nativeDetector;
  nativeChecked = true;
  if (typeof BarcodeDetector !== 'function') return (nativeDetector = null);
  try {
    nativeDetector = new BarcodeDetector({ formats: ['qr_code'] });
  } catch {
    nativeDetector = null;
  }
  return nativeDetector;
}

/** true se la scansione da fotocamera è possibile su questo browser */
export function canScanQr() {
  return Boolean(nativeQrDetector()) || typeof jsQR === 'function';
}

/**
 * Avvia il <video> in modo affidabile su ogni browser.
 * Ritorna true se i frame sono disponibili.
 */
export async function ensureVideoPlaying(video) {
  if (!video) return false;
  video.setAttribute('playsinline', '');   // iOS: niente fullscreen forzato
  video.setAttribute('webkit-playsinline', '');
  video.muted = true;                      // autoplay consentito
  video.defaultMuted = true;
  if (!video.srcObject) return false;
  try {
    await video.play();
  } catch {
    // alcuni browser rifiutano il play() senza gesture: riproviamo al metadata
    await new Promise((resolve) => {
      const retry = () => { video.play().catch(() => {}); resolve(); };
      video.addEventListener('loadedmetadata', retry, { once: true });
      setTimeout(resolve, 1500);
    });
  }
  // attendiamo che ci sia davvero qualcosa da disegnare
  if (video.readyState >= 2 && video.videoWidth > 0) return true;
  return await new Promise((resolve) => {
    const done = () => resolve(video.videoWidth > 0);
    video.addEventListener('loadeddata', done, { once: true });
    setTimeout(() => resolve(video.videoWidth > 0), 2500);
  });
}

const scratch = typeof document !== 'undefined' ? document.createElement('canvas') : null;
let nativeMissCount = 0;

/**
 * Legge UN frame dal <video>. Ritorna la stringa del QR o null.
 * Non lancia mai: un frame perso non deve fermare il loop.
 */
export async function readQrFrame(video) {
  if (!video || !video.videoWidth || !video.videoHeight) return null;

  const native = nativeQrDetector();
  if (native) {
    try {
      const codes = await native.detect(video);
      const hit = codes.find((c) => c && typeof c.rawValue === 'string' && c.rawValue.length);
      if (hit) { nativeMissCount = 0; return hit.rawValue; }
      if (typeof jsQR !== 'function') return null;
      // se il detector nativo è attivo, campiona jsQR solo 1 frame su 8 per risparmiare CPU/batteria
      if ((++nativeMissCount % 8) !== 0) return null;
    } catch {
      /* frame non pronto */
    }
  }

  if (typeof jsQR !== 'function' || !scratch) return null;
  try {
    const w = video.videoWidth;
    const h = video.videoHeight;
    const long = Math.max(w, h);
    let scale = long > MAX_SIDE ? MAX_SIDE / long : 1;
    if (Math.min(w, h) * scale < MIN_SIDE && long > MIN_SIDE) {
      scale = Math.max(scale, MIN_SIDE / Math.min(w, h));
    }
    const dw = Math.max(1, Math.round(w * scale));
    const dh = Math.max(1, Math.round(h * scale));
    scratch.width = dw;
    scratch.height = dh;
    const ctx = scratch.getContext('2d', { willReadFrequently: true });
    if (!ctx) return null;
    ctx.drawImage(video, 0, 0, dw, dh);
    const img = ctx.getImageData(0, 0, dw, dh);
    const found = jsQR(img.data, dw, dh, { inversionAttempts: 'dontInvert' });
    return found && typeof found.data === 'string' && found.data.length ? found.data : null;
  } catch {
    return null;
  }
}

/**
 * Loop di scansione su un <video>. `onCode(text)` riceve ogni lettura.
 * `shouldRun()` permette di fermare il loop (privacy) fuori dalla schermata.
 * Ritorna la funzione di stop.
 */
export function startScanLoop(video, onCode, shouldRun) {
  let stopped = false;
  let busy = false;

  const tick = async () => {
    if (stopped) return;
    if (!shouldRun()) {
      // fuori schermata: nessuna analisi e niente requestAnimationFrame a 60 Hz
      // (con più loop attivi consumava batteria anche dalla Home)
      setTimeout(tick, 400);
      return;
    }
    if (!busy) {
      busy = true;
      try {
        const text = await readQrFrame(video);
        if (text && !stopped) onCode(text);
      } catch { /* frame perso */ }
      busy = false;
    }
    // ~12 fps bastano e risparmiano batteria su mobile
    setTimeout(() => requestAnimationFrame(tick), 80);
  };
  requestAnimationFrame(tick);
  return () => { stopped = true; };
}
