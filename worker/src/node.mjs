/**
 * UrielChat — Nodo unificato production-ready su Cloudflare Durable Objects
 * (SQLite + WebSocket Hibernation) per Rendezvous coerente + Federated BYO-Wake.
 */

const ROOM_TTL_MS = 10 * 60 * 1000;
const BLOB_TTL_MS = 2 * 60 * 1000;
const MAX_BLOBS = 8;
const MAX_BLOB_SIZE = 32 * 1024;
const SUB_TTL_MS = 90 * 24 * 3600 * 1000;
const TARGET_RATE_LIMIT = 15;
const HASH_RE = /^[a-f0-9]{64}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;
const ROOM_RE = /^[a-f0-9]{32}$/;

const PUSH_HOSTS = [
  'fcm.googleapis.com',
  'updates.push.services.mozilla.com',
  'web.push.apple.com',
  'notify.windows.com',
];

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
  'access-control-allow-headers': 'content-type, authorization',
  'cache-control': 'no-store',
};

const json = (obj, status = 200) => status === 204
  ? new Response(null, { status: 204, headers: CORS })
  : new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', ...CORS } });

const b64url = (bytes) => {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

const shaHex = async (text) => {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, '0')).join('');
};

function validEndpoint(sub) {
  if (!sub || typeof sub.endpoint !== 'string') return null;
  let u;
  try { u = new URL(sub.endpoint); } catch { return null; }
  if (u.protocol !== 'https:') return null;
  const host = u.hostname.toLowerCase();
  if (!PUSH_HOSTS.some((h) => host === h || host.endsWith('.' + h))) return null;
  return { endpoint: sub.endpoint };
}

function checkBearer(request, secret) {
  if (!secret) return true;
  const auth = request.headers.get('authorization') || '';
  const got = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (got.length !== secret.length) return false;
  let diff = 0;
  for (let i = 0; i < got.length; i++) diff |= got.charCodeAt(i) ^ secret.charCodeAt(i);
  return diff === 0;
}

async function checkPow(token, nonce, bits) {
  if (!bits || bits <= 0) return true;
  if (typeof nonce !== 'string' || nonce.length > 32) return false;
  const dig = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token + ':' + nonce)));
  const full = Math.floor(bits / 8);
  const rem = bits % 8;
  for (let i = 0; i < full; i++) if (dig[i] !== 0) return false;
  if (rem && (dig[full] & ((0xff << (8 - rem)) & 0xff)) !== 0) return false;
  return true;
}

async function vapidAuth(endpoint, env) {
  const jwk = JSON.parse(env.VAPID_PRIVATE_JWK);
  const subject = env.VAPID_SUBJECT || 'mailto:admin@urielchat.org';
  const part = (o) => b64url(new TextEncoder().encode(JSON.stringify(o)));
  const input = part({ typ: 'JWT', alg: 'ES256' }) + '.' + part({
    aud: new URL(endpoint).origin,
    exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: subject,
  });
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(input)));
  return 'vapid t=' + input + '.' + b64url(sig) + ',k=' + env.VAPID_PUBLIC;
}

/* ---------- Durable Object: Stanza Rendezvous (WS Hibernation + HTTP) ---------- */

export class RoomDO {
  constructor(state) {
    this.state = state;
    this.room = { blobs: [], base: 0, createdAt: Date.now() };
    this.loaded = false;
  }

  async _load() {
    if (this.loaded) return;
    const saved = await this.state.storage.get('room');
    if (saved && Date.now() - saved.createdAt <= ROOM_TTL_MS) this.room = saved;
    this.loaded = true;
  }

  async _save() {
    await this.state.storage.put('room', this.room);
  }

  _trim() {
    const now = Date.now();
    let drop = 0;
    while (drop < this.room.blobs.length && now - this.room.blobs[drop].t > BLOB_TTL_MS) drop++;
    if (this.room.blobs.length - drop > MAX_BLOBS) drop = this.room.blobs.length - MAX_BLOBS;
    if (drop > 0) {
      this.room.blobs.splice(0, drop);
      this.room.base += drop;
    }
  }

  _broadcastLive(blob, excludeWs = null) {
    const sockets = this.state.getWebSockets?.() || [];
    const frame = JSON.stringify({ blob });
    for (const ws of sockets) {
      if (ws === excludeWs) continue;
      try { ws.send(frame); } catch {}
    }
  }

  _pushBlob(blob) {
    this._trim();
    this.room.createdAt = Date.now();
    this.room.blobs.push({ blob, t: Date.now() });
    this._broadcastLive(blob);
  }

  async webSocketMessage(ws, message) {
    let body;
    try { body = JSON.parse(String(message)); } catch { return; }
    if (!body || typeof body.blob !== 'string' || body.blob.length > MAX_BLOB_SIZE) return;
    if (body.live === true) {
      this._broadcastLive(body.blob, ws);
      return;
    }
    await this._load();
    this._pushBlob(body.blob);
    await this._save();
  }

  async fetch(request) {
    await this._load();
    const url = new URL(request.url);

    if (request.headers.get('upgrade')?.toLowerCase() === 'websocket' && typeof WebSocketPair !== 'undefined') {
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.state.acceptWebSocket(server);
      this._trim();
      for (const b of this.room.blobs) { try { server.send(JSON.stringify({ blob: b.blob })); } catch {} }
      return new Response(null, { status: 101, webSocket: client });
    }

    if (url.pathname.endsWith('/push') && request.method === 'POST') {
      const raw = await request.text();
      if (raw.length > MAX_BLOB_SIZE + 256) return json({ error: 'blob troppo grande' }, 413);
      let body;
      try { body = JSON.parse(raw); } catch { body = null; }
      if (!body || typeof body.blob !== 'string' || body.blob.length > MAX_BLOB_SIZE) {
        return json({ error: 'blob non valido' }, 400);
      }
      if (body.live === true) {
        this._broadcastLive(body.blob);
        return json({ ok: true, live: true });
      }
      this._pushBlob(body.blob);
      await this._save();
      return json({ ok: true, count: this.room.blobs.length });
    }

    if (url.pathname.endsWith('/poll') && request.method === 'GET') {
      this._trim();
      const parsed = parseInt(url.searchParams.get('after') ?? '-1', 10);
      const after = Number.isFinite(parsed) ? parsed : -1;
      if (after >= this.room.base + this.room.blobs.length) return json({ reset: true });
      const pos = Math.max(0, after + 1 - this.room.base);
      const next = this.room.blobs[pos];
      if (!next) return json({}, 204);
      return json({ blob: next.blob, index: this.room.base + pos, t: next.t });
    }

    if (url.pathname.endsWith('/clear') && request.method === 'POST') {
      this.room.base += this.room.blobs.length;
      this.room.blobs = [];
      this.room.createdAt = Date.now();
      await this._save();
      return json({ ok: true });
    }

    this.room.createdAt = Date.now();
    await this._save();
    return json({ id: url.pathname.split('/').pop() });
  }
}

/* ---------- Durable Object: Federated BYO-Wake ---------- */

export class WakeDO {
  constructor(state, env = {}) {
    this.state = state;
    this.env = env;
    this.targetRates = new Map();
  }

  _targetLimited(hash) {
    const now = Date.now();
    const list = (this.targetRates.get(hash) || []).filter((t) => now - t < 60000);
    if (list.length >= TARGET_RATE_LIMIT) { this.targetRates.set(hash, list); return true; }
    list.push(now);
    this.targetRates.set(hash, list);
    return false;
  }

  async fetch(request) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === 'POST' && (path === '/wake/register' || path === '/push/register')) {
      if (!checkBearer(request, this.env.ADMIN_SECRET || this.env.PUSH_ADMIN_SECRET)) {
        return json({ error: 'non autorizzato' }, 401);
      }
      const b = await request.json().catch(() => null);
      const sub = validEndpoint(b?.subscription);
      if (!sub) return json({ error: 'sottoscrizione non valida' }, 400);
      const hashes = Array.isArray(b?.hashes) ? b.hashes : (typeof b?.hash === 'string' ? [b.hash] : []);
      if (!hashes.length || hashes.length > 200) return json({ error: 'hashes non validi' }, 400);
      const exp = Date.now() + SUB_TTL_MS;
      let count = 0;
      for (const h of hashes) {
        if (typeof h !== 'string' || !HASH_RE.test(h)) continue;
        await this.state.storage.put('h:' + h, { endpoint: sub.endpoint, exp });
        count++;
      }
      if (!count) return json({ error: 'nessun hash valido' }, 400);
      return json({ ok: true, count });
    }

    if (request.method === 'POST' && (path === '/wake/unregister' || path === '/push/unregister')) {
      if (!checkBearer(request, this.env.ADMIN_SECRET || this.env.PUSH_ADMIN_SECRET)) {
        return json({ error: 'non autorizzato' }, 401);
      }
      const b = await request.json().catch(() => null);
      const hashes = Array.isArray(b?.hashes) ? b.hashes : (typeof b?.hash === 'string' ? [b.hash] : []);
      let count = 0;
      for (const h of hashes.slice(0, 200)) {
        if (typeof h !== 'string' || !HASH_RE.test(h)) continue;
        await this.state.storage.delete('h:' + h);
        count++;
      }
      return json({ ok: true, count });
    }

    if (request.method === 'POST' && (path === '/wake/ring' || path === '/push/wake')) {
      const b = await request.json().catch(() => null);
      if (typeof b?.token !== 'string' || !TOKEN_RE.test(b.token)) {
        return json({ error: 'token non valido' }, 400);
      }
      const bits = Number(this.env.POW_BITS || 0);
      if (path === '/wake/ring' && bits > 0 && !(await checkPow(b.token, b.pow, bits))) {
        return json({ error: 'pow richiesto' }, 403);
      }
      const hash = await shaHex('urielchat-wake-v1:' + b.token);
      if (this._targetLimited(hash)) return json({ error: 'rate limit target' }, 429);
      const rec = await this.state.storage.get('h:' + hash);
      if (!rec || (rec.exp && Date.now() > rec.exp)) {
        if (rec) await this.state.storage.delete('h:' + hash);
        return json({ error: 'contatto non disponibile' }, 404);
      }
      if (!this.env.VAPID_PRIVATE_JWK || !this.env.VAPID_PUBLIC) {
        return json({ error: 'server senza chiavi VAPID' }, 500);
      }
      const res = await fetch(rec.endpoint, {
        method: 'POST',
        headers: {
          authorization: await vapidAuth(rec.endpoint, this.env),
          ttl: '600',
          urgency: 'high',
          'content-length': '0',
        },
      });
      if (res.status === 404 || res.status === 410) {
        await this.state.storage.delete('h:' + hash);
        return json({ error: 'sottoscrizione scaduta' }, 410);
      }
      if (res.status < 200 || res.status >= 300) return json({ error: 'push rifiutato', status: res.status }, 502);
      return json({ ok: true });
    }

    return json({ error: 'not found' }, 404);
  }
}

/* ---------- Rate-limit anti-abuso per /turn/ice ---------- */
const TURN_RL_WINDOW_MS = 10 * 60 * 1000;
const TURN_RL_MAX = 12;
const turnHits = new Map();

function turnOriginAllowed(origin, env) {
  if (!origin) return false;
  if (env.TURN_ALLOWED_ORIGIN && origin === env.TURN_ALLOWED_ORIGIN) return true;
  return origin === 'https://urielchat.urielsec.com'
    || /^https:\/\/[a-z0-9-]+\.urielchat\.pages\.dev$/i.test(origin)
    || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin);
}

function turnRateLimited(ip) {
  const now = Date.now();
  if (turnHits.size > 2000) {
    for (const [k, v] of turnHits) if (now - v.t > TURN_RL_WINDOW_MS) turnHits.delete(k);
  }
  const rec = turnHits.get(ip);
  if (!rec || now - rec.t > TURN_RL_WINDOW_MS) {
    turnHits.set(ip, { t: now, n: 1 });
    return false;
  }
  rec.n += 1;
  return rec.n > TURN_RL_MAX;
}

/* ---------- Entrypoint Worker ---------- */

export default {
  async fetch(request, env = {}) {
    if (request.method === 'OPTIONS') return json({}, 204);
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === 'GET' && (path === '/health' || path === '/push/health')) {
      return json({
        ok: true,
        persistent: Boolean(env.ROOMS && env.WAKE),
        vapid: Boolean(env.VAPID_PRIVATE_JWK && env.VAPID_PUBLIC),
        turn: Boolean(env.CF_TURN_KEY_ID && env.CF_TURN_API_TOKEN),
        powBits: Number(env.POW_BITS || 0),
      });
    }

    if (request.method === 'POST' && path === '/turn/ice') {
      if (!env.CF_TURN_KEY_ID || !env.CF_TURN_API_TOKEN) {
        return json({ error: 'turn non configurato' }, 501);
      }
      const origin = request.headers.get('origin') || '';
      if (!turnOriginAllowed(origin, env)) {
        return json({ error: 'origin non consentita' }, 403);
      }
      const ip = request.headers.get('cf-connecting-ip') || 'unknown';
      if (turnRateLimited(ip)) {
        return json({ error: 'rate limit turn' }, 429);
      }
      try {
        const cfUrl = `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(env.CF_TURN_KEY_ID)}/credentials/generate-ice-servers`;
        const res = await fetch(cfUrl, {
          method: 'POST',
          headers: {
            authorization: `Bearer ${env.CF_TURN_API_TOKEN}`,
            'content-type': 'application/json',
          },
          body: JSON.stringify({ ttl: 3600 }),
        });
        if (!res.ok) return json({ error: 'turn upstream error', status: res.status }, 502);
        const data = await res.json();
        if (!Array.isArray(data?.iceServers) || !data.iceServers.length) {
          return json({ error: 'turn payload non valido' }, 502);
        }
        return json({ iceServers: data.iceServers, ttl: 3600 });
      } catch {
        return json({ error: 'turn non raggiungibile' }, 502);
      }
    }

    if (path.startsWith('/wake/') || path.startsWith('/push/')) {
      const stub = env.WAKE.get(env.WAKE.idFromName('default'));
      return stub.fetch(request);
    }

    const wsMatch = path.match(/^\/ws\/([a-f0-9]{32})$/);
    if (wsMatch) {
      const stub = env.ROOMS.get(env.ROOMS.idFromName(wsMatch[1]));
      return stub.fetch(request);
    }

    if (path === '/room' && request.method === 'POST') {
      const bytes = crypto.getRandomValues(new Uint8Array(16));
      const id = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
      return json({ id });
    }

    const roomMatch = path.match(/^\/room\/([a-f0-9]{32})(?:\/(push|poll|clear))?$/);
    if (roomMatch && ROOM_RE.test(roomMatch[1])) {
      const stub = env.ROOMS.get(env.ROOMS.idFromName(roomMatch[1]));
      return stub.fetch(request);
    }

    return json({ error: 'not found' }, 404);
  },
};
