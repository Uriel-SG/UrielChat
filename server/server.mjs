/**
 * UrielChat — server di sviluppo locale HTTPS.
 *
 * Scopo: servire la PWA via HTTPS locale (richiesto da WebCrypto, getUserMedia
 * e service worker su mobile) con header di sicurezza completi.
 * NON è parte dell'app: in produzione basta qualsiasi static hosting.
 *
 * Uso: npm run dev  (prima: npm run tls:locale se i certificati mancano)
 */
import https from 'node:https';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize, dirname, sep } from 'node:path';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import relay from '../worker/src/relay.mjs';
import push from '../worker/src/push.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', 'public');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.webp': 'image/webp',   // senza questo, con nosniff il browser blocca il logo
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon',
};

const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self' https: wss:; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=(self), microphone=(self), geolocation=(self), payment=()',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-embedder-policy': 'credentialless',
  'cross-origin-resource-policy': 'same-origin',
};

/**
 * Relay rendezvous locale (SOLO sviluppo/test): monta lo STESSO modulo del
 * Worker Cloudflare sotto /relay, così il flusso "contatto fidato" è provabile
 * in locale senza deploy. In produzione si usa il Worker (URL nelle Impostazioni).
 */
async function serveWorkerModule(mod, prefix, req, res, path, env) {
  try {
    const search = new URL(req.url, 'https://x').search || '';
    const upstreamPath = (path.replace(prefix, '') || '/') + search;
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const init = {
      method: req.method,
      headers: {
        'content-type': req.headers['content-type'] || 'application/json',
        // i test danno a ogni dispositivo il suo indirizzo: il limite del relay è per IP
        'cf-connecting-ip': req.headers['x-forwarded-for'] || '127.0.0.1',
      },
    };
    if (chunks.length) init.body = Buffer.concat(chunks);
    const response = await mod.fetch(new Request('https://worker.local' + upstreamPath, init), env || {});
    const headers = { ...SECURITY_HEADERS };
    response.headers.forEach((value, key) => { headers[key] = value; });
    headers['cache-control'] = 'no-store';
    if (response.status === 204) { res.writeHead(204, headers); res.end(); return; }
    res.writeHead(response.status, headers);
    res.end(Buffer.from(await response.arrayBuffer()));
  } catch {
    res.writeHead(500, { ...SECURITY_HEADERS });
    res.end('errore relay');
  }
}

const server = https.createServer(
  {
    key: await readFile(new URL('../certs/localhost-key.pem', import.meta.url)),
    cert: await readFile(new URL('../certs/localhost.pem', import.meta.url)),
  },
  async (req, res) => {
    try {
      let path = decodeURIComponent(new URL(req.url, 'https://x').pathname);

      // relay rendezvous locale (dev/test) — prima del fallback SPA
      if (path === '/relay' || path.startsWith('/relay/')) {
        await serveWorkerModule(relay, '/relay', req, res, path);
        return;
      }

      // mini push server (dev/test): STESSO modulo del Worker, come il relay.
      // Le chiavi VAPID si passano per ambiente, es.:
      //   $env:VAPID_PUBLIC='...'; $env:VAPID_PRIVATE_JWK='...'; npm run dev
      if (path === '/push' || path.startsWith('/push/')) {
        await serveWorkerModule(push, '/push', req, res, path, process.env);
        return;
      }

      if (path === '/') path = '/index.html';

      // anti path traversal: risolvi e verifica che resti sotto ROOT.
      // Il confronto include il separatore finale: un semplice startsWith(ROOT)
      // accetterebbe anche una cartella sorella tipo "public-altro".
      const resolved = normalize(join(ROOT, path));
      if (resolved !== ROOT && !resolved.startsWith(ROOT + sep)) {
        res.writeHead(403, { ...SECURITY_HEADERS });
        res.end('forbidden');
        return;
      }

      let body;
      let type = 'application/octet-stream';
      try {
        body = await readFile(resolved);
        type = MIME[extname(resolved).toLowerCase()] || type;
      } catch {
        // fallback SPA: qualsiasi 404 di path torna all'app shell
        body = await readFile(join(ROOT, 'index.html'));
        type = 'text/html; charset=utf-8';
      }

      res.writeHead(200, {
        'content-type': type,
        'cache-control': 'no-store',
        ...SECURITY_HEADERS,
      });
      res.end(body);
    } catch {
      res.writeHead(500, { ...SECURITY_HEADERS });
      res.end('errore interno');
    }
  },
);

const PORT = 8443;
server.listen(PORT, () => {
  console.log(`UrielChat dev server: https://localhost:${PORT}`);
  console.log('(Certificato self-signed: accetta l\'avviso del browser.)');
});
