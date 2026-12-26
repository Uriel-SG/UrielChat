/**
 * UrielChat — Service Worker (offline PWA).
 *
 * Strategia network-first con fallback cache:
 * - Online: le risorse stessa-origine arrivano SEMPRE dalla rete (aggiorni
 *   l'app e il telefono si allinea al prossimo caricamento) e la cache si
 *   aggiorna in background.
 * - Offline: si serve la cache; per le navigazioni vale la app shell.
 * - Cross-origin (rendezvous relay opzionale): mai toccato.
 *
 * NOTA: cache-first è giusto per icone, ma per HTML/CSS/JS rende
 * indesiderabili aggiornamenti (cache "avvelenata" durante lo sviluppo).
 */

const CACHE = 'urielchat-v78'; // bump = la vecchia cache viene eliminata
const APP_SHELL = [
  './',
  './index.html',
  './manifest.webmanifest',
  './css/style.css',
  './css/screens.css',
  './js/main.js',
  './js/scan.js',
  './js/crypto/util.js',
  './js/crypto/identity.js',
  './js/crypto/session.js',
  './js/crypto/ml-kem-768.js',
  './js/crypto/schnorr-secp256k1.js',
  './js/store/db.js',
  './js/store/backup.js',
  './js/store/history.js',
  './js/store/vault.js',
  './js/ui/i18n.js',
  './js/ui/modal.js',
  './js/ui/integrity.js',
  './js/net/channel.js',
  './js/net/connect.js',
  './js/net/invite.js',
  './js/net/rendezvous.js',
  './js/net/envelope.js',
  './js/net/rendezvous-flow.js',
  './js/net/wss-channel.js',
  './js/net/ring.js',
  './js/net/answer-watch.js',
  './js/net/msg-ref.js',
  './js/net/push.js',
  './js/net/media.js',
  './js/net/transport/index.js',
  './js/net/transport/mqtt-ws.js',
  './js/net/transport/public-bus.js',
  './js/net/transport/relay-transport.js',
  './js/net/transport/nostr-transport.js',
  './js/net/transport/node-ws-transport.js',
  './js/vendor/qrcode.js',
  './js/vendor/jsqr.js',
  './icons/icon.svg',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-512.png',
  './icons/apple-touch-icon-180.png',
  './icons/favicon.png',
  './icons/logo.webp',
  './icons/bg_cyber.webp',
];

/**
 * Copia "pulita" di una risposta arrivata dopo un redirect. Cloudflare Pages
 * risponde 308 a /index.html: il browser RIFIUTA una risposta con
 * `redirected: true` per aprire una pagina, quindi l'app installata (che parte
 * da /index.html) offline non si apriva pur avendo tutto in cache.
 */
async function withoutRedirect(res) {
  if (!res.redirected) return res;
  return new Response(await res.blob(), { status: res.status, statusText: res.statusText, headers: res.headers });
}

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    await Promise.all(APP_SHELL.map(async (u) => {
      const res = await fetch(new Request(u, { cache: 'reload' }));
      if (res.ok) await cache.put(u, await withoutRedirect(res));
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    for (const k of keys) {
      if (k !== CACHE) await caches.delete(k);
    }
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  const url = new URL(req.url);

  // SOLO GET, SOLO stessa origine, mai endpoint API/WS (/relay, /push, /wake, /ws)
  if (req.method !== 'GET' || url.origin !== self.location.origin) return;
  if (/^\/(relay|push|wake|ws)(?:\/|$)/.test(url.pathname)) return;

  event.respondWith((async () => {
    const cache = await caches.open(CACHE);
    try {
      const isCode = req.mode === 'navigate' || /\.(?:html|css|js|webmanifest)$/i.test(url.pathname);
      const res = await fetch(isCode ? new Request(req, { cache: 'no-cache' }) : req);
      if (res.ok && res.type === 'basic') {
        const put = withoutRedirect(res.clone()).then((r) => cache.put(req, r)).catch(() => {});
        try { event.waitUntil(put); } catch { /* evento già concluso */ }
      }
      return res;
    } catch {
      // OFFLINE: cache
      const cached = await cache.match(req, { ignoreSearch: true });
      if (cached) return cached;
      if (req.mode === 'navigate') {
        const fallback = await cache.match('./index.html');
        if (fallback) return fallback;
      }
      return new Response('', { status: 504, statusText: 'offline' });
    }
  })());
});

/* ---------- push: notifiche AD APP CHIUSA (opt-in) ---------- */

/**
 * Il push arriva VUOTO (nessun payload): così né il mini server né il servizio
 * push del browser hanno qualcosa da leggere. Si mostra un avviso generico;
 * aprendo l'app si vede chi sta chiamando. Il flusso è: notifica → l'utente
 * tocca → l'app si apre → lì parte il collegamento (il chiamante insiste per
 * diversi minuti, quindi c'è tempo).
 */
const PAGE_ACK_MS = 1200;       // una pagina sospesa non risponde: non la si aspetta
const PAGE_VERDICT_MS = 14000;  // poco più dell'attesa della pagina (answer-watch.js)

// Safari/iOS revoca l'iscrizione se un push non mostra nulla: lì si avvisa sempre
const MUST_NOTIFY = /AppleWebKit/.test(self.navigator.userAgent) && !/Chrome|Chromium/.test(self.navigator.userAgent);

const openPages = () => self.clients.matchAll({ type: 'window', includeUncontrolled: true });

/** Chiede a una pagina se il push è di chi risponde a una SUA chiamata. */
function askPage(client) {
  return new Promise((resolve) => {
    const { port1, port2 } = new MessageChannel();
    let timer = setTimeout(() => resolve(null), PAGE_ACK_MS);
    port1.onmessage = ({ data }) => {
      clearTimeout(timer);
      if (data?.wait) timer = setTimeout(() => resolve(null), PAGE_VERDICT_MS);
      else resolve(data?.answer === true ? data : null);
    };
    client.postMessage({ k: 'push-query' }, [port2]);
  });
}

async function onPush() {
  let answer = null;
  try {
    answer = (await Promise.all((await openPages()).map(askPage))).find(Boolean) || null;
    // sono nella chat e il contatto che ho chiamato si sta collegando: niente da annunciare
    if (answer && !MUST_NOTIFY && (await openPages()).some((c) => c.visibilityState === 'visible')) return;
  } catch { /* nel dubbio si avvisa */ }
  await self.registration.showNotification('UrielChat', {
    body: answer?.body || 'Qualcuno ti sta chiamando. Tocca per aprire l\'app.',
    tag: 'urielchat-push',
    renotify: true,
    icon: './icons/icon-192.png',
    badge: './icons/icon-192.png',
    data: { url: './' },
  });
}

self.addEventListener('push', (event) => { event.waitUntil(onPush()); });

/* ---------- notifiche ---------- */

/**
 * Le notifiche di chiamata sono mostrate dal Service Worker
 * (`registration.showNotification`): su Android `new Notification()` non è
 * supportato, quindi questa è l'unica strada che funziona ovunque.
 * Toccando la notifica si riporta in primo piano l'app già aperta.
 */
self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const target = (event.notification.data && event.notification.data.url) || './';
  event.waitUntil((async () => {
    const clientList = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const client of clientList) {
      if ('focus' in client) {
        try { await client.focus(); return; } catch { /* prova il prossimo */ }
      }
    }
    if (self.clients.openWindow) await self.clients.openWindow(target);
  })());
});

