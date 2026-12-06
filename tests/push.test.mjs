/**
 * Test del mini push server (worker/src/push.mjs).
 *
 * Copre le proprietà che contano per la sicurezza:
 *  - il JWT VAPID è firmato DAVVERO con ES256 (si verifica con la chiave pubblica);
 *  - l'endpoint push è limitato ai servizi ufficiali (anti-SSRF);
 *  - si sveglia SOLO chi ha registrato l'hash del proprio token;
 *  - il push parte VUOTO (nessun dato da leggere per il servizio push);
 *  - le sottoscrizioni scadute (410) vengono ripulite;
 *  - rate limit e validazione degli input.
 */
import { strict as assert } from 'node:assert';
import push from '../worker/src/push.mjs';

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

const b64url = (bytes) => Buffer.from(bytes).toString('base64url');
const hex = async (text) => Buffer.from(
  await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))).toString('hex');

const WAKE_INFO = 'urielchat-wake-v1';
const PUSH_URL = 'https://fcm.googleapis.com/fcm/send/abc123';
const SUBSCRIPTION = { endpoint: PUSH_URL, keys: { p256dh: 'p'.repeat(40), auth: 'a'.repeat(20) } };

/* chiavi VAPID vere, generate qui: la firma viene verificata per davvero */
const vapid = await crypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const privJwk = await crypto.subtle.exportKey('jwk', vapid.privateKey);
const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', vapid.publicKey));
const env = {
  VAPID_PRIVATE_JWK: JSON.stringify(privJwk),
  VAPID_PUBLIC: b64url(pubRaw),
  VAPID_SUBJECT: 'mailto:test@urielchat.local',
};

/** Cattura l'invio verso il servizio push e risponde come richiesto. */
let lastPush = null;
let pushStatus = 201;
globalThis.fetch = async (url, init) => {
  lastPush = { url: String(url), init };
  return new Response('', { status: pushStatus });
};

const call = (path, body, method = 'POST', ip = '10.0.0.' + Math.floor(Math.random() * 250)) =>
  push.fetch(new Request('https://push.test' + path, {
    method,
    headers: { 'content-type': 'application/json', 'cf-connecting-ip': ip },
    body: body === undefined ? undefined : JSON.stringify(body),
  }), env);

const token = 'tok_' + 'x'.repeat(30);
const hashOf = (t) => hex(WAKE_INFO + ':' + t);

await check('health: risponde e dichiara il supporto VAPID', async () => {
  const res = await call('/push/health', undefined, 'GET');
  assert.equal(res.status, 200);
  const info = await res.json();
  assert.equal(info.ok, true);
  assert.equal(info.vapid, true);
  assert.equal(info.persistent, false, 'senza binding KV deve dichiararsi volatile');
});

await check('register: accetta una sottoscrizione di un servizio push ufficiale', async () => {
  const res = await call('/push/register', { hashes: [await hashOf(token)], subscription: SUBSCRIPTION });
  assert.equal(res.status, 200);
  assert.equal((await res.json()).count, 1);
});

await check('register: RIFIUTA host non ufficiali (anti-SSRF)', async () => {
  const res = await call('/push/register', {
    hashes: [await hashOf(token)],
    subscription: { endpoint: 'https://evil.example/steal', keys: SUBSCRIPTION.keys },
  });
  assert.equal(res.status, 400);
  const res2 = await call('/push/register', {
    hashes: [await hashOf(token)],
    subscription: { endpoint: 'http://fcm.googleapis.com/x', keys: SUBSCRIPTION.keys },
  });
  assert.equal(res2.status, 400, 'solo https');
});

await check('register: input invalidi respinti (hash, elenco vuoto, troppi)', async () => {
  assert.equal((await call('/push/register', { hashes: [], subscription: SUBSCRIPTION })).status, 400);
  assert.equal((await call('/push/register', { hashes: ['zz'], subscription: SUBSCRIPTION })).status, 400);
  const troppi = Array.from({ length: 201 }, () => 'a'.repeat(64));
  assert.equal((await call('/push/register', { hashes: troppi, subscription: SUBSCRIPTION })).status, 400);
});

await check('wake: token sconosciuto → 404 (non si sveglia chi non ha registrato)', async () => {
  lastPush = null;
  const res = await call('/push/wake', { token: 'mai_registrato_' + 'y'.repeat(20) });
  assert.equal(res.status, 404);
  assert.equal(lastPush, null, 'nessun invio deve essere partito');
});

await check('wake: token valido → push VUOTO con VAPID firmato ES256', async () => {
  lastPush = null;
  const res = await call('/push/wake', { token });
  assert.equal(res.status, 200);
  assert.ok(lastPush, 'deve partire un invio');
  assert.equal(lastPush.url, PUSH_URL);
  assert.equal(lastPush.init.method, 'POST');

  const h = lastPush.init.headers;
  assert.equal(h['content-length'], '0');
  assert.equal(h.ttl, '600');   // la sveglia deve sopravvivere al doze per tutta la chiamata
  assert.equal(h.urgency, 'high');
  assert.equal(lastPush.init.body, undefined, 'il push NON deve avere payload');

  // --- verifica REALE del JWT VAPID ---
  const auth = h.authorization;
  assert.ok(auth.startsWith('vapid t='), 'formato authorization');
  const jwt = auth.slice('vapid t='.length).split(',k=')[0];
  assert.equal(auth.split(',k=')[1], env.VAPID_PUBLIC, 'la chiave pubblica annunciata è quella giusta');

  const [h64, p64, s64] = jwt.split('.');
  const header = JSON.parse(Buffer.from(h64, 'base64url').toString());
  const claims = JSON.parse(Buffer.from(p64, 'base64url').toString());
  assert.equal(header.alg, 'ES256');
  assert.equal(header.typ, 'JWT');
  assert.equal(claims.aud, 'https://fcm.googleapis.com', 'aud = origine dell endpoint');
  assert.equal(claims.sub, env.VAPID_SUBJECT);
  assert.ok(claims.exp > Date.now() / 1000, 'exp nel futuro');

  const key = await crypto.subtle.importKey('raw', pubRaw,
    { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key,
    Buffer.from(s64, 'base64url'), new TextEncoder().encode(h64 + '.' + p64));
  assert.equal(ok, true, 'la firma ES256 del JWT deve essere valida');
});

await check('wake: token malformato → 400', async () => {
  assert.equal((await call('/push/wake', { token: 'corto' })).status, 400);
  assert.equal((await call('/push/wake', { token: 'con spazi ' + 'x'.repeat(20) })).status, 400);
  assert.equal((await call('/push/wake', {})).status, 400);
});

await check('wake: sottoscrizione scaduta (410) → ripulita e segnalata', async () => {
  pushStatus = 410;
  const t = 'scaduto_' + 'z'.repeat(20);
  await call('/push/register', { hashes: [await hashOf(t)], subscription: SUBSCRIPTION });
  const res = await call('/push/wake', { token: t });
  assert.equal(res.status, 410);
  pushStatus = 201;
  assert.equal((await call('/push/wake', { token: t })).status, 404,
    'la sottoscrizione scaduta va rimossa');
});

await check('unregister: dopo la disiscrizione non si viene più svegliati', async () => {
  const t = 'disiscritto_' + 'w'.repeat(20);
  await call('/push/register', { hashes: [await hashOf(t)], subscription: SUBSCRIPTION });
  await call('/push/unregister', { hashes: [await hashOf(t)] });
  assert.equal((await call('/push/wake', { token: t })).status, 404);
});

await check('rate limit per IP: oltre il tetto risponde 429', async () => {
  const ip = '192.0.2.77';
  let ultimo = 200;
  for (let i = 0; i < 125; i++) {
    ultimo = (await call('/push/wake', { token: 'nope_' + 'q'.repeat(20) }, 'POST', ip)).status;
  }
  assert.equal(ultimo, 429);
});

await check('metodi/percorsi sconosciuti → 404, OPTIONS → 204', async () => {
  assert.equal((await call('/push/altro', {})).status, 404);
  assert.equal((await call('/push/register', undefined, 'GET')).status, 404);
  const pre = await push.fetch(new Request('https://push.test/push/register', { method: 'OPTIONS' }), env);
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('access-control-allow-origin'), '*');
});

await check('accetta sia "/health" (Worker nudo) sia "/push/health" (dietro prefisso)', async () => {
  const url = 'https://push.test/push/health';
  const res = await push.fetch(new Request(url, { method: 'GET' }), env);
  assert.equal(res.status, 200, 'forma con prefisso (usata dal dev server/percorsi dedicati)');
  assert.equal((await res.json()).ok, true);
});

await check('rate limit per target hash + PUSH_ADMIN_SECRET', async () => {
  const secEnv = { ...env, PUSH_ADMIN_SECRET: 'super-segreto' };
  const t = 'target_' + 'k'.repeat(20);
  const h = await hashOf(t);
  const unauth = await push.fetch(new Request('https://push.test/push/register', {
    method: 'POST', headers: { 'content-type': 'application/json', 'cf-connecting-ip': '10.1.1.1' },
    body: JSON.stringify({ hashes: [h], subscription: SUBSCRIPTION }),
  }), secEnv);
  assert.equal(unauth.status, 401);

  const auth = await push.fetch(new Request('https://push.test/push/register', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer super-segreto', 'cf-connecting-ip': '10.1.1.1' },
    body: JSON.stringify({ hashes: [h], subscription: SUBSCRIPTION }),
  }), secEnv);
  assert.equal(auth.status, 200);

  let status = 200;
  for (let i = 0; i < 16; i++) {
    status = (await push.fetch(new Request('https://push.test/push/wake', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'cf-connecting-ip': '10.2.2.' + (i + 1) },
      body: JSON.stringify({ token: t }),
    }), secEnv)).status;
  }
  assert.equal(status, 429, 'superato il rate limit per target hash anche con IP diversi');
});

console.log(`\npush (worker): ${passed} passati, ${failed} falliti`);
if (failed) process.exit(1);
