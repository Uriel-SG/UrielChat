/**
 * E2E fotocamera/QR.
 *
 * PERCHÉ QUESTI TEST: il bug segnalato era "chiede i permessi ma resta nero,
 * non legge nulla". Le cause erano due: nessun video.play() atteso e nessun
 * decodificatore (BarcodeDetector è solo Chromium; il vendor qrcode.js GENERA
 * soltanto). Qui la pipeline video è REALE: disegniamo il QR con lo stesso
 * drawQr dell'app su un canvas, lo passiamo come MediaStream al <video> e
 * verifichiamo che la decodifica restituisca il codice esatto.
 */
import { test, expect } from './fixtures.mjs';

const ALIAS = 'ScanTest';

/** Crea l'identità e torna in home. */
async function createIdentity(page, alias = ALIAS) {
  await page.fill('#input-alias', alias);
  await page.click('button:has-text("Crea identità sicura")');
  await page.waitForSelector('#screen-home.active');
}

/**
 * Sostituisce getUserMedia con una "fotocamera finta" che inquadra il QR di
 * `text`: canvas -> captureStream -> <video>. La pipeline video resta quella
 * vera del browser (play(), readyState, drawImage dal video).
 */
async function installFakeCamera(page, text) {
  await page.evaluate(async (code) => {
    const { drawQr } = await import('/js/net/channel.js');
    navigator.mediaDevices.getUserMedia = async () => {
      const canvas = document.createElement('canvas');
      canvas.width = 1000;
      canvas.height = 1000;
      const ctx = canvas.getContext('2d');
      const qrCanvas = document.createElement('canvas');
      const info = drawQr(qrCanvas, code);
      const paint = () => {
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.drawImage(qrCanvas, 50, 50, 900, 900);
      };
      paint();
      const stream = canvas.captureStream(0);
      // ridisegna e spingi un frame: un canvas statico non ne produrrebbe
      const timer = setInterval(() => { paint(); canvas.requestFrame(); }, 150);
      window.__fakeCam = { info, stop: () => clearInterval(timer) };
      return stream;
    };
  }, text);
}

test('il <video> produce frame davvero (non resta nero) e readQrFrame legge il codice', async ({ page }) => {
  await createIdentity(page);

  const result = await page.evaluate(async () => {
    const { drawQr } = await import('/js/net/channel.js');
    const scan = await import('/js/scan.js');

    const code = 'UC3I.' + 'A'.repeat(400);   // payload lungo come un invito reale
    const qrCanvas = document.createElement('canvas');
    const info = drawQr(qrCanvas, code);

    const stream = qrCanvas.captureStream(8);   // frame AUTOMATICI: non dipende
                                                // da requestFrame (inaffidabile qui)
    const video = document.createElement('video');
    video.muted = true;
    video.setAttribute('playsinline', '');
    video.srcObject = stream;
    const playing = await scan.ensureVideoPlaying(video);

    let read = null;
    for (let i = 0; i < 20 && !read; i++) {
      qrCanvas.requestFrame?.();
      read = await scan.readQrFrame(video);
      if (!read) await new Promise((r) => setTimeout(r, 120));
    }

    // Nessun falso positivo: pipeline NUOVA (canvas bianco -> video), così il
    // primo frame è già bianco. Riusare lo stesso canvas/video non è
    // affidabile: Chromium può continuare a mostrare l'ultimo frame del QR.
    const blankCanvas = document.createElement('canvas');
    blankCanvas.width = qrCanvas.width;
    blankCanvas.height = qrCanvas.height;
    const bctx = blankCanvas.getContext('2d');
    bctx.fillStyle = '#ffffff';
    bctx.fillRect(0, 0, blankCanvas.width, blankCanvas.height);
    const blankStream = blankCanvas.captureStream(8);
    const blankVideo = document.createElement('video');
    blankVideo.muted = true;
    blankVideo.setAttribute('playsinline', '');
    blankVideo.srcObject = blankStream;
    await scan.ensureVideoPlaying(blankVideo);

    let onBlank = 'mai letto';
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 100));
      onBlank = await scan.readQrFrame(blankVideo);
      if (onBlank === null) break;
    }

    stream.getTracks().forEach((t) => t.stop());
    blankStream.getTracks().forEach((t) => t.stop());
    return {
      playing,
      videoWidth: video.videoWidth,
      blankVideoWidth: blankVideo.videoWidth,
      canScan: scan.canScanQr(),
      modules: info.modules,
      pxPerModule: info.pxPerModule,
      matches: read === code,
      onBlank,
    };
  });

  expect(result.canScan).toBe(true);
  expect(result.playing).toBe(true);            // bug "resta nero": play() atteso
  expect(result.videoWidth).toBeGreaterThan(0); // frame disponibili
  expect(result.blankVideoWidth).toBeGreaterThan(0); // anche il video bianco ha frame
  expect(result.matches).toBe(true);            // decodifica esatta del codice
  expect(result.onBlank).toBe(null);            // nessun falso positivo su bianco
  expect(result.modules).toBeGreaterThan(60);   // QR denso: serve pxPerModule alto
  expect(result.pxPerModule).toBeGreaterThanOrEqual(3);
});

test('percorso jsQR (browser senza BarcodeDetector, es. iOS/Firefox): legge lo stesso QR', async ({ page }) => {
  await createIdentity(page);

  const result = await page.evaluate(async () => {
    delete window.BarcodeDetector;              // forza il fallback vendored
    const { drawQr } = await import('/js/net/channel.js');
    const scan = await import('/js/scan.js');

    const code = 'UC3A.' + 'B'.repeat(400);
    const qrCanvas = document.createElement('canvas');
    drawQr(qrCanvas, code);
    const stream = qrCanvas.captureStream(0);

    const video = document.createElement('video');
    video.muted = true;
    video.srcObject = stream;
    await scan.ensureVideoPlaying(video);

    let read = null;
    for (let i = 0; i < 20 && !read; i++) {
      qrCanvas.requestFrame?.();
      read = await scan.readQrFrame(video);
      if (!read) await new Promise((r) => setTimeout(r, 120));
    }
    stream.getTracks().forEach((t) => t.stop());
    return { matches: read === code, canScan: scan.canScanQr() };
  });

  expect(result.canScan).toBe(true);
  expect(result.matches).toBe(true);
});

test('flusso con fotocamera: Bob inquadra il QR di Alice e produce la risposta UC3A', async ({ browser }) => {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const alice = await context.newPage();
  const bob = await context.newPage();
  await alice.goto('/');
  await bob.goto('/');

  // Alice ospita e genera UN SOLO codice
  await alice.fill('#input-alias', 'Alice');
  await alice.click('button:has-text("Crea identità sicura")');
  await alice.waitForSelector('#screen-home.active');
  await alice.click('#btn-host');
  await alice.waitForFunction(
    () => document.querySelector('#host-code-text').value.startsWith('UC3I.'),
    null, { timeout: 15000 });
  const invite = await alice.locator('#host-code-text').inputValue();

  // Bob: "fotocamera" che inquadra il QR di Alice
  await createIdentity(bob, 'Bob');
  await installFakeCamera(bob, invite);
  await bob.click('#btn-join');

  // il video deve produrre immagini (bug "resta nero")
  await bob.waitForFunction(() => {
    const v = document.querySelector('#camera-preview');
    return v && v.videoWidth > 0 && !v.paused;
  }, null, { timeout: 15000 });
  await expect(bob.locator('#camera-error')).toBeHidden();

  // lo scan loop legge il QR e l'app passa da sola al passo 2 con la risposta
  await bob.waitForFunction(
    () => document.querySelector('#host-code-text').value.startsWith('UC3A.'),
    null, { timeout: 30000 });
  await expect(bob.locator('#screen-host')).toHaveClass(/active/);
  const answer = await bob.locator('#host-code-text').inputValue();
  expect(answer.length).toBeLessThan(900);      // anche la risposta sta in UN QR

  // privacy: la fotocamera è spenta dopo l'handshake
  await bob.waitForFunction(() => {
    const v = document.querySelector('#camera-preview');
    return !v || !v.srcObject;
  }, null, { timeout: 10000 });

  await context.close();
});
