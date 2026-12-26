import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { gzipSync } from 'node:zlib';
import { dirname, extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

/** Server che imita Cloudflare Pages (308 su /index.html, gzip); su localhost il service worker è attivo. */

const PUB = normalize(join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'public'));
const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml',
  '.webmanifest': 'application/manifest+json', '.png': 'image/png', '.webp': 'image/webp',
};

export async function startPagesLike() {
  const srv = createServer(async (req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    if (path === '/index.html') { res.writeHead(308, { location: '/' }); res.end(); return; }
    const file = normalize(join(PUB, path === '/' ? 'index.html' : path));
    try {
      if (!file.startsWith(PUB + sep)) throw new Error('fuori da public');
      const body = gzipSync(await readFile(file));
      res.writeHead(200, { 'content-type': MIME[extname(file)] || 'application/octet-stream', 'content-encoding': 'gzip' });
      res.end(body);
    } catch { res.writeHead(404); res.end(); }
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return {
    base: 'http://localhost:' + srv.address().port,
    stop: () => new Promise((r) => { srv.close(r); srv.closeAllConnections(); }),
  };
}
