/**
 * UrielChat — Cloudflare Worker rendezvous.
 *
 * Burattinaio MUTO per l'handshake WebRTC: non vede mai i messaggi.
 * Deploy gratuito: `npx wrangler deploy` (vedi worker/wrangler.toml).
 *
 * Sicurezza:
 * - Nessun dato persistito su disco: tutto in memoria dell'isolato.
 * - Blob e stanze scadono (TTL 10 min, max 8 blob per stanza).
 * - CORS aperto su POST/GET per l'app PWA (nessun cookie, nessun credenziale).
 * - Rate limit elementare per IP (sliding window in memoria).
 */

const ROOM_TTL_MS = 10 * 60 * 1000;   // 10 minuti
const MAX_BLOBS = 8;                  // finestra: si tengono solo gli ultimi N
const BLOB_TTL_MS = 2 * 60 * 1000;    // i blob vecchi non servono più a nessuno
const MAX_BLOB_SIZE = 16 * 1024;      // una busta vera è ~1 KB (il client ne accetta al
                                      // massimo 16 KB): così 400 stanze x 8 blob restano
                                      // ben sotto il limite di memoria di un Worker
const RATE_LIMIT = 600;               // richieste / minuto / IP: l'ascolto di più
                                      // contatti salvati fa polling su più stanze
const MAX_ROOMS = 400;                // tetto globale stanze (anti-DoS memoria)

const ROOM_ID_RE = /^[a-f0-9]{32}$/;  // id stanza: 128 bit esadecimali

const rooms = new Map();   // roomId -> { blobs: [], base: number, createdAt: string }
const rate = new Map();    // ip -> [timestamps]

/**
 * Tiene la stanza limitata SENZA perderne la numerazione: si scartano i blob
 * più vecchi (scaduti o oltre la finestra) e si avanza `base`, così gli indici
 * assoluti restano crescenti e il polling con `after` continua a funzionare.
 *
 * PERCHÉ SERVE: le stanze dei contatti salvati vengono RIUSATE ad ogni
 * richiamo. Senza potatura si riempivano, il push veniva rifiutato e le
 * chiamate smettevano di funzionare finché la stanza non scadeva.
 */
function trimBlobs(room) {
  const now = Date.now();
  let drop = 0;
  while (drop < room.blobs.length && now - room.blobs[drop].t > BLOB_TTL_MS) drop++;
  if (room.blobs.length - drop > MAX_BLOBS) drop = room.blobs.length - MAX_BLOBS;
  if (drop > 0) {
    room.blobs.splice(0, drop);
    room.base += drop;
  }
}

function cleanExpired() {
  const now = Date.now();
  for (const [id, room] of rooms) {
    trimBlobs(room);
    if (now - room.createdAt > ROOM_TTL_MS) rooms.delete(id);
  }
  for (const [ip, stamps] of rate) {
    const fresh = stamps.filter((t) => now - t < 60000);
    if (fresh.length === 0) rate.delete(ip); else rate.set(ip, fresh);
  }
}

function rateLimited(ip) {
  cleanExpired();
  const stamps = rate.get(ip) || [];
  if (stamps.length >= RATE_LIMIT) return true;
  stamps.push(Date.now());
  rate.set(ip, stamps);
  return false;
}

function randomId() {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

const json = (obj, status = 200) => {
  // 204 non può avere body (spec fetch): gestito esplicitamente
  if (status === 204) {
    return new Response(null, {
      status: 204,
      headers: {
        'access-control-allow-origin': '*',
        'access-control-allow-methods': 'GET, POST, OPTIONS',
        'access-control-allow-headers': 'content-type',
        'cache-control': 'no-store',
      },
    });
  }
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'content-type': 'application/json',
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET, POST, OPTIONS',
      'access-control-allow-headers': 'content-type',
      'cache-control': 'no-store',
    },
  });
};

function clientIp(request) {
  return request.headers.get('cf-connecting-ip')
    || request.headers.get('x-forwarded-for')?.split(',')[0]?.trim()
    || 'unknown';
}

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const ip = clientIp(request);

    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, POST, OPTIONS', 'access-control-allow-headers': 'content-type' } });

    if (rateLimited(ip)) return json({ error: 'rate limit' }, 429);

    // POST /room — crea stanza con id casuale
    if (request.method === 'POST' && url.pathname === '/room') {
      cleanExpired();
      if (rooms.size >= MAX_ROOMS) return json({ error: 'relay saturo' }, 503);
      const id = randomId();
      rooms.set(id, { blobs: [], base: 0, createdAt: Date.now() });
      return json({ id });
    }

    // POST /room/:id — stanza deterministica (contatti fidati: id derivato
    // dalle due impronte, così entrambi i dispositivi la ritrovano senza QR).
    // Idempotente: se esiste già la riusa e ne rinnova il TTL.
    // Nota di sicurezza: l'id scelto dal client NON è una fonte di verità.
    // Un terzo che "occupa" la stanza può al massimo offrire un handshake
    // falso, che fallisce la verifica della firma/impronta lato app.
    const own = url.pathname.match(/^\/room\/([a-f0-9]{32})$/);
    if (request.method === 'POST' && own) {
      cleanExpired();
      const id = own[1];
      const existing = rooms.get(id);
      if (existing) {
        existing.createdAt = Date.now();      // rinnova TTL
        return json({ id });
      }
      if (!ROOM_ID_RE.test(id)) return json({ error: 'id stanza non valido' }, 400);
      if (rooms.size >= MAX_ROOMS) return json({ error: 'relay saturo' }, 503);
      rooms.set(id, { blobs: [], base: 0, createdAt: Date.now() });
      return json({ id });
    }

    const m = url.pathname.match(/^\/room\/([a-f0-9]{32})\/(push|poll|clear)$/);
    if (!m) return json({ error: 'not found' }, 404);
    const [, roomId, action] = m;
    const room = rooms.get(roomId);
    if (!room) return json({ error: 'stanza inesistente o scaduta' }, 404);

    // POST /room/:id/clear — svuota i blob. Serve alla stanza deterministica:
    // viene riusata tra chiamate dello stesso contatto, quindi chi inizia la
    // chiamata (lato host) la ripulisce dai blob della chiamata precedente.
    // Non aggiunge né toglie fiducia: al massimo un abuso causa un DoS,
    // già contenuto dal rate limit per IP.
    if (action === 'clear' && request.method === 'POST') {
      // la numerazione NON riparte da 0: chi è in ascolto ha già un cursore
      // `after` e con indici ripartiti da capo perderebbe i blob successivi
      room.base += room.blobs.length;
      room.blobs = [];
      room.createdAt = Date.now();
      return json({ ok: true });
    }

    if (action === 'push' && request.method === 'POST') {
      const declared = Number(request.headers.get('content-length') || 0);
      if (declared > MAX_BLOB_SIZE + 256) return json({ error: 'blob troppo grande' }, 413);
      const raw = await request.text().catch(() => '');
      if (raw.length > MAX_BLOB_SIZE + 256) return json({ error: 'blob troppo grande' }, 413);
      let body = null;
      try { body = JSON.parse(raw); } catch { body = null; }
      if (!body || typeof body.blob !== 'string' || body.blob.length > MAX_BLOB_SIZE) {
        return json({ error: 'blob non valido' }, 400);
      }
      // niente più "stanza piena": si tiene una finestra degli ultimi blob,
      // così le stanze riusate non si saturano mai
      trimBlobs(room);
      room.createdAt = Date.now();   // stanza in uso: non deve scadere
      room.blobs.push({ blob: body.blob, t: Date.now() });
      return json({ ok: true, count: room.blobs.length });
    }

    if (action === 'poll' && request.method === 'GET') {
      const parsed = parseInt(url.searchParams.get('after') ?? '-1', 10);
      const after = Number.isFinite(parsed) ? parsed : -1;
      // indice assoluto = base + posizione; se il client è rimasto indietro
      // gli si dà il più vecchio blob ancora disponibile (niente buchi)
      room.createdAt = Date.now();   // qualcuno è in ascolto: la stanza resta viva
      // cursore OLTRE la fine: la stanza è stata ricreata (scaduta e riaperta)
      // e la numerazione è ripartita. Senza avvisarlo, il client chiederebbe
      // indici inesistenti per sempre e perderebbe tutte le chiamate nuove.
      if (after >= room.base + room.blobs.length) return json({ reset: true });
      let pos = after + 1 - room.base;
      if (pos < 0) pos = 0;
      const next = room.blobs[pos];
      if (next === undefined) return json({}, 204);
      return json({ blob: next.blob, index: room.base + pos, t: next.t });
    }

    return json({ error: 'method not allowed' }, 405);
  },
};
