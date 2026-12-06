/**
 * Sonda di sviluppo: misura le dimensioni reali dell'handshake (SDP + critto)
 * per dimensionare il QR. Uso: node tests/probe-payload.mjs
 * Non è un test: stampa i numeri e il SDP grezzo così si progettano le
 * compattazioni sui dati veri, non a intuito.
 */
import { chromium } from 'playwright';
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BASE = 'https://localhost:8443';

const server = spawn(process.execPath, [join(ROOT, 'server', 'server.mjs')], { cwd: ROOT });
await new Promise((r) => setTimeout(r, 1800));

const browser = await chromium.launch();
const page = await browser.newContext({ ignoreHTTPSErrors: true }).then((c) => c.newPage());
await page.goto(BASE + '/index.html', { waitUntil: 'load' });

await page.evaluate(async () => {
  const { createIdentity } = await import('./js/crypto/identity.js');
  const { makeHandshake } = await import('./js/crypto/session.js');
  const { deflateString } = await import('./js/net/channel.js');
  const id = await createIdentity('Sonda');
  const hs = await makeHandshake(id);
  const pc = new RTCPeerConnection({ iceServers: [] });
  pc.createDataChannel('urielchat', { ordered: true });
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  await new Promise((res) => {
    if (pc.iceGatheringState === 'complete') return res();
    const t = setTimeout(res, 4000);
    pc.addEventListener('icegatheringstatechange', () => {
      if (pc.iceGatheringState === 'complete') { clearTimeout(t); res(); }
    });
  });
  const sdp = pc.localDescription.sdp;
  const json = JSON.stringify({
    p: 'UC1', sdp,
    hs: { ecdhPub: hs.ecdhPub, ephPub: hs.ephPub, sig: hs.sig },
    fp: id.fingerprint, alias: id.alias,
    pk: btoa(String.fromCharCode(...id.ecdsaPubRaw)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  });
  window.__probe = {
    sdp,
    sdpBytes: new TextEncoder().encode(sdp).length,
    sdpLines: sdp.trim().split('\n').map((l) => l.trim()),
    jsonBytes: new TextEncoder().encode(json).length,
    deflatedB64: (await deflateString(json)).length,
    hsSizes: {
      ecdhPub: hs.ecdhPub.length, ephPub: hs.ephPub.length, sig: hs.sig.length,
      fp: id.fingerprint.length,
    },
    iceState: pc.iceGatheringState,
  };
  pc.close();
});

const probe = await page.evaluate(() => window.__probe);
console.log('--- SDP offerta (riga per riga, con lunghezze) ---');
for (const line of probe.sdpLines) console.log(String(line.length).padStart(4), '|', line);
console.log('\nSDP byte:', probe.sdpBytes, '| righe:', probe.sdpLines.length);
console.log('JSON byte:', probe.jsonBytes);
console.log('deflate-raw + base64url (payload attuale):', probe.deflatedB64, 'caratteri');
console.log('campi handshake (caratteri):', JSON.stringify(probe.hsSizes));
console.log('gathering:', probe.iceState);

await browser.close();
server.kill();
