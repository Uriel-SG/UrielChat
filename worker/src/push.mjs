/**
 * UrielChat — mini push server (Web Push + VAPID) per le notifiche AD APP CHIUSA.
 *
 * OPZIONALE e SPENTO di default: l'app funziona benissimo senza. Chi lo attiva
 * accetta che esista un server che vede *metadati* (quale dispositivo vuole
 * svegliare quale, e quando) e MAI i contenuti: la notifica è **vuota e
 * generica**, quindi nemmeno il servizio push del browser vede nomi o testi.
 *
 * AUTORIZZAZIONE (nessuna identità custodita dal server):
 * - ogni coppia di contatti ha un "token di sveglia" derivato end-to-end dai
 *   loro segreti ECDH (vedi public/js/net/push.js): entrambi i lati lo
 *   calcolano da soli, non viaggia mai in rete.
 * - chi VUOLE essere svegliato registra `sha256(token)` → la sua sottoscrizione.
 * - chi chiama presenta il token: il server calcola l'hash e, se lo conosce,
 *   invia il push. Il server non può inventarsi un token valido né risalire ai
 *   due contatti, e non può leggere nulla.
 *
 * Deploy gratuito: `npx wrangler deploy` in worker/ (vedi wrangler.toml).
 * Richiede: binding KV `PUSH` + secret VAPID_PRIVATE_JWK / VAPID_PUBLIC.
 * Senza binding KV funziona in memoria (SOLO test locali: non sopravvive tra
 * isolate diversi, quindi non è utilizzabile in produzione).
 */

const RATE_LIMIT = 120;              // richieste / minuto / IP
const TARGET_RATE_LIMIT = 15;        // sveglie / minuto / target hash (anti push-bombing)
const MAX_HASHES = 200;              // token per registrazione (tanti contatti)
const HASH_RE = /^[a-f0-9]{64}$/;    // sha256 esadecimale
const TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;   // base64url
const WAKE_INFO = 'urielchat-wake-v1';
const SUB_TTL_SEC = 90 * 24 * 3600;  // le sottoscrizioni push scadono: 90 giorni

/**
 * Host ammessi per l'endpoint push. IMPRESCINDIBILE: senza questo il server
 * farebbe una POST verso un URL scelto dal client (SSRF verso la rete interna).
 * Sono i servizi push ufficiali dei browser.
 */
const PUSH_HOSTS = [
  'fcm.googleapis.com',
  'updates.push.services.mozilla.com',
  'web.push.apple.com',
  'notify.windows.com',
];

const rate = new Map();        // ip -> [timestamps]
const targetRate = new Map();  // hash -> [timestamps]
const memory = new Map();      // fallback senza KV (test)

function cleanBucket(map) {
  const now = Date.now();
  for (const [k, stamps] of map) {
    const fresh = stamps.filter((t) => now - t < 60000);
    if (fresh.length === 0) map.delete(k); else map.set(k, fresh);
  }
}

function hitLimit(map, key, limit) {
  cleanBucket(map);
  const stamps = map.get(key) || [];
  if (stamps.length >= limit) return true;
  stamps.push(Date.now());
  map.set(key, stamps);
  return false;
}

function rateLimited(ip) {
  return hitLimit(rate, ip, RATE_LIMIT);
}

function targetLimited(hash) {
  return hitLimit(targetRate, hash, TARGET_RATE_LIMIT);
}

function clientIp(request) {
  return request.headers.get('cf-connecting-ip')
    || request.headers.get('x-forwarded-for')?.split(',')[0]?.trim()
    || 'unknown';
}

function authOk(request, env) {
  const secret = env?.PUSH_ADMIN_SECRET;
  if (!secret) return true;
  const auth = request.headers.get('authorization') || '';
  const got = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (got.length !== secret.length) return false;
  let diff = 0;
  for (let i = 0; i < got.length; i++) diff |= got.charCodeAt(i) ^ secret.charCodeAt(i);
  return diff === 0;
}

/** Wrapper minimo su KV, con fallback in memoria per i test locali. */
function makeStore(env) {
  const kv = env && env.PUSH;
  if (kv && typeof kv.get === 'function') {
    return {
      persistent: true,
      get: (k) => kv.get(k),
      put: (k, v) => kv.put(k, v, { expirationTtl: SUB_TTL_SEC }),
      remove: (k) => kv.delete(k),
    };
  }
  return {
    persistent: false,
    get: async (k) => (memory.has(k) ? memory.get(k) : null),
    put: async (k, v) => { memory.set(k, v); },
    remove: async (k) => { memory.delete(k); },
  };
}

const b64url = (bytes) => {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

const hex = async (text) => {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
};

/** Sottoscrizione push valida E verso un servizio push ufficiale (anti-SSRF). Non salva chiavi p256dh/auth inutilizzate. */
function validSubscription(s) {
  if (!s || typeof s.endpoint !== 'string') return null;
  let url;
  try { url = new URL(s.endpoint); } catch { return null; }
  if (url.protocol !== 'https:') return null;
  const host = url.hostname.toLowerCase();
  if (!PUSH_HOSTS.some((h) => host === h || host.endsWith('.' + h))) return null;
  return { endpoint: s.endpoint };
}

/** JWT ES256 per VAPID: prova al servizio push che la richiesta viene da noi. */
async function vapidAuth(endpoint, env) {
  const jwk = JSON.parse(env.VAPID_PRIVATE_JWK);
  const subject = env.VAPID_SUBJECT || 'mailto:admin@urielchat.org';
  const part = (obj) => b64url(new TextEncoder().encode(JSON.stringify(obj)));
  const input = part({ typ: 'JWT', alg: 'ES256' }) + '.' + part({
    aud: new URL(endpoint).origin,
    exp: Math.floor(Date.now() / 1000) + 12 * 3600,
    sub: subject,
  });
  const key = await crypto.subtle.importKey('jwk', jwk,
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  // WebCrypto restituisce gia' r||s (formato JWS ES256): nessuna conversione DER
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(input)));
  return 'vapid t=' + input + '.' + b64url(sig) + ',k=' + env.VAPID_PUBLIC;
}

/**
 * Invia un push VUOTO (nessun payload): il service worker mostra un avviso
 * generico. Cosi' nel messaggio non c'e' alcun dato — ne' nomi ne' cifrato —
 * e nemmeno il servizio push del browser puo' leggere qualcosa.
 */
async function sendPush(subscription, env) {
  const res = await fetch(subscription.endpoint, {
    method: 'POST',
    headers: {
      authorization: await vapidAuth(subscription.endpoint, env),
      // chi chiama insiste fino a 10 minuti: un telefono in doze per più di
      // un minuto non riceverebbe mai l'unica sveglia inviata
      ttl: '600',
      urgency: 'high',
      'content-length': '0',
    },
  });
  return res.status;
}

const json = (obj, status = 200) => new Response(JSON.stringify(obj), {
  status,
  headers: {
    'content-type': 'application/json',
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'content-type, authorization',
    'cache-control': 'no-store',
  },
});

const noContent = () => new Response(null, {
  status: 204,
  headers: {
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': 'content-type, authorization',
  },
});

export default {
  async fetch(request, env = {}) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/^\/push(?=\/|$)/, '') || '/';
    const ip = clientIp(request);
    const store = makeStore(env);

    if (request.method === 'OPTIONS') return noContent();

    if (request.method === 'GET' && path === '/health') {
      return json({
        ok: true,
        persistent: store.persistent,
        vapid: Boolean(env.VAPID_PRIVATE_JWK && env.VAPID_PUBLIC),
      });
    }

    if (rateLimited(ip)) return json({ error: 'rate limit' }, 429);

    const body = async () => {
      const parsed = await request.json().catch(() => null);
      return parsed && typeof parsed === 'object' ? parsed : null;
    };

    if (request.method === 'POST' && path === '/register') {
      if (!authOk(request, env)) return json({ error: 'non autorizzato' }, 401);
      const b = await body();
      const sub = validSubscription(b?.subscription);
      if (!Array.isArray(b?.hashes) || b.hashes.length === 0 || b.hashes.length > MAX_HASHES) {
        return json({ error: 'hashes non validi' }, 400);
      }
      if (!sub) return json({ error: 'sottoscrizione push non valida o non supportata' }, 400);
      const stored = JSON.stringify(sub);
      let count = 0;
      try {
        for (const h of b.hashes) {
          if (typeof h !== 'string' || !HASH_RE.test(h)) continue;
          if (await store.get('hash:' + h) !== stored) await store.put('hash:' + h, stored);
          count++;
        }
      } catch {
        return json({ error: 'archivio del server non disponibile, riprova più tardi' }, 503);
      }
      if (!count) return json({ error: 'nessun hash valido' }, 400);
      return json({ ok: true, count });
    }

    if (request.method === 'POST' && path === '/unregister') {
      if (!authOk(request, env)) return json({ error: 'non autorizzato' }, 401);
      const b = await body();
      if (!Array.isArray(b?.hashes)) return json({ error: 'hashes non validi' }, 400);
      let count = 0;
      for (const h of b.hashes.slice(0, MAX_HASHES)) {
        if (typeof h !== 'string' || !HASH_RE.test(h)) continue;
        await store.remove('hash:' + h);
        count++;
      }
      return json({ ok: true, count });
    }

    if (request.method === 'POST' && path === '/wake') {
      const b = await body();
      if (typeof b?.token !== 'string' || !TOKEN_RE.test(b.token)) {
        return json({ error: 'token non valido' }, 400);
      }
      const targetHash = await hex(WAKE_INFO + ':' + b.token);
      if (targetLimited(targetHash)) return json({ error: 'rate limit destinatario' }, 429);
      const key = 'hash:' + targetHash;
      const raw = await store.get(key);
      if (!raw) return json({ error: 'contatto non disponibile per il push' }, 404);
      if (!env.VAPID_PRIVATE_JWK || !env.VAPID_PUBLIC) {
        return json({ error: 'server push senza chiavi VAPID configurate' }, 500);
      }
      let status;
      try {
        status = await sendPush(JSON.parse(raw), env);
      } catch {
        return json({ error: 'servizio push non raggiungibile' }, 502);
      }
      // 404/410 = sottoscrizione scaduta: si ripulisce e l'app lo verra' detto
      if (status === 404 || status === 410) {
        await store.remove(key);
        return json({ error: 'sottoscrizione scaduta' }, 410);
      }
      if (status < 200 || status >= 300) return json({ error: 'push rifiutato', status }, 502);
      return json({ ok: true });
    }

    return json({ error: 'not found' }, 404);
  },
};
