/**
 * Test del trasporto bus pubblico (public/js/net/transport/public-bus.js).
 *
 * Un broker MQTT in-memory fa da "hub": due trasporti indipendenti (due
 * dispositivi) si iscrivono alla stessa stanza e si scambiano una busta.
 * Verifica il FAN-OUT e la proprietà che conta: chi pubblica non riceve il
 * proprio messaggio, l'altro sì.
 */
import { strict as assert } from 'node:assert';
import { PublicBusTransport, topicFor, DEFAULT_BROKERS } from '../public/js/net/transport/public-bus.js';
import { PACKET, parsePackets, decodePublish } from '../public/js/net/transport/mqtt-ws.js';

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

const decoder = new TextDecoder();

/** Broker MQTT minimale in memoria: CONNECT/SUBSCRIBE/PUBLISH (QoS 0). */
class HubBroker {
  constructor() { this.clients = new Set(); this.subs = new Map(); }  // topic -> Set<client>

  connect() {
    const client = { socket: null, topics: new Set(), subscriptions: new Map() };
    const socket = {
      binaryType: 'arraybuffer',
      send: (bytes) => this.#onSend(client, bytes),
      close: () => { this.clients.delete(client); },
    };
    client.socket = socket;
    this.clients.add(client);
    queueMicrotask(() => socket.onopen?.());
    return socket;
  }

  #deliver(client, bytes) { client.socket.onmessage?.({ data: bytes }); }

  #onSend(client, bytes) {
    for (const packet of parsePackets(bytes).packets) {
      if (packet.type === PACKET.CONNECT) {
        this.#deliver(client, Uint8Array.of(0x20, 0x02, 0x00, 0x00));
      } else if (packet.type === PACKET.SUBSCRIBE) {
        const pid = (packet.body[0] << 8) | packet.body[1];
        const len = (packet.body[2] << 8) | packet.body[3];
        const topic = decoder.decode(packet.body.slice(4, 4 + len));
        client.topics.add(topic);
        if (!this.subs.has(topic)) this.subs.set(topic, new Set());
        this.subs.get(topic).add(client);
        this.#deliver(client, Uint8Array.of(0x90, 0x03, (pid >> 8) & 0xff, pid & 0xff, 0x00));
      } else if (packet.type === PACKET.PUBLISH) {
        const { topic } = decodePublish(packet.body);
        for (const peer of this.subs.get(topic) || []) {
          if (peer === client) continue;             // niente eco al mittente
          this.#deliver(peer, bytes);
        }
      }
    }
  }

  /** Il broker "cade": chiude tutte le connessioni senza che il client lo chieda. */
  dropAll() {
    for (const client of [...this.clients]) client.socket.onclose?.({ code: 1006, reason: 'drop' });
    this.clients.clear();
    this.subs.clear();
  }
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const hub = new HubBroker();
const makeTransport = () => new PublicBusTransport({
  brokers: ['wss://hub.test/mqtt'],
  wsFactory: () => hub.connect(),
  reconnectDelayMs: 30,      // riconnessione rapida: i test non aspettano
});

await check('lista broker di default: solo wss e almeno due per il failover', () => {
  assert.ok(DEFAULT_BROKERS.length >= 2);
  for (const b of DEFAULT_BROKERS) assert.ok(b.startsWith('wss://'), b);
});

await check('topicFor: accetta solo id stanza a 32 cifre esadecimali', () => {
  assert.equal(topicFor('a'.repeat(32)), 'p/' + 'a'.repeat(32));
  assert.throws(() => topicFor('corto'), /non valido/);
  assert.throws(() => topicFor('z'.repeat(32)), /non valido/);
});

await check('due dispositivi si incontrano nella stessa stanza', async () => {
  const room = '1'.repeat(32);
  const alice = makeTransport();
  const bob = makeTransport();

  const received = [];
  const offBob = await bob.subscribe(room, (payload) => received.push(payload));
  const offAlice = await alice.subscribe(room, () => { throw new Error('Alice non deve ricevere il proprio invio'); });

  await alice.publish(room, 'UCB1.busta-di-alice');
  await new Promise((r) => setTimeout(r, 20));

  assert.deepEqual(received, ['UCB1.busta-di-alice'], 'Bob deve ricevere esattamente la busta');

  offBob(); offAlice();
  alice.close(); bob.close();
});

await check('stanze diverse non si parlano (isolamento dei topic)', async () => {
  const a = makeTransport();
  const b = makeTransport();
  const got = [];
  const offB = await b.subscribe('2'.repeat(32), (p) => got.push(p));
  await a.publish('3'.repeat(32), 'UCB1.per-un-altra-stanza');
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(got, []);
  offB(); a.close(); b.close();
});

await check('dopo l\'off non arrivano più consegne', async () => {
  const room = '4'.repeat(32);
  const a = makeTransport();
  const b = makeTransport();
  const got = [];
  const off = await b.subscribe(room, (p) => got.push(p));
  await a.publish(room, 'UCB1.prima');
  await new Promise((r) => setTimeout(r, 20));
  off();
  await a.publish(room, 'UCB1.dopo');
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(got, ['UCB1.prima']);
  a.close(); b.close();
});

await check('close() interrompe il trasporto', async () => {
  const t = makeTransport();
  await t.ready();
  t.close();
  await assert.rejects(() => t.publish('5'.repeat(32), 'UCB1.x'), /chiuso/);
});

await check('riconnessione: se il broker cade, l\'ascolto si ripristina da solo', async () => {
  const room = '9'.repeat(32);
  const a = makeTransport();
  const b = makeTransport();
  const got = [];
  await b.subscribe(room, (p) => got.push(p));

  await a.publish(room, 'UCB1.prima');
  await wait(40);
  assert.deepEqual(got, ['UCB1.prima'], 'consegna normale prima del guasto');

  hub.dropAll();                     // il broker chiude TUTTO (guasto reale)
  await wait(250);                   // tempo per riconnessione + ri-iscrizione

  await a.publish(room, 'UCB1.dopo');
  await wait(80);
  assert.deepEqual(got, ['UCB1.prima', 'UCB1.dopo'],
    'dopo la caduta del broker deve tornare a ricevere (era il bug: silenzio fino al reload)');

  a.close(); b.close();
});

await check('riconnessione: i broker vivi restano utilizzabili durante il guasto', async () => {
  const room = '8'.repeat(32);
  const hub2 = new HubBroker();
  const mk = () => new PublicBusTransport({
    brokers: ['wss://morto.test/mqtt', 'wss://vivo.test/mqtt'],
    wsFactory: (url) => (url.includes('morto') ? { send() {}, close() { throw new Error('no'); } } : hub2.connect()),
    connectTimeoutMs: 60,
    reconnectDelayMs: 30,
  });
  const b = mk();
  const got = [];
  await b.subscribe(room, (p) => got.push(p));
  assert.equal(b.aliveClients(), 1, 'solo il broker vivo è connesso');

  const a = new PublicBusTransport({
    brokers: ['wss://vivo.test/mqtt'],
    wsFactory: () => hub2.connect(),
    reconnectDelayMs: 30,
  });
  await a.publish(room, 'UCB1.via-vivo');
  await wait(50);
  assert.deepEqual(got, ['UCB1.via-vivo'], 'il failover mantiene il canale utilizzabile');
  a.close(); b.close();
});

await check('un broker che non risponde non rallenta: pronti appena risponde il primo', async () => {
  const room = '7'.repeat(32);
  const vivo = new HubBroker(), lento = new HubBroker();
  const mk = () => new PublicBusTransport({
    brokers: ['wss://muto.test/mqtt', 'wss://lento.test/mqtt', 'wss://vivo.test/mqtt'],
    wsFactory: (url) => {
      if (url.includes('muto')) return { send() {}, close() {} };          // non risponde mai
      if (url.includes('vivo')) return vivo.connect();
      const s = lento.connect(); const open = () => s.onopen2?.();
      Object.defineProperty(s, 'onopen', { set(fn) { s.onopen2 = fn; setTimeout(open, 120); }, get: () => undefined });
      return s;
    },
    connectTimeoutMs: 1500, reconnectDelayMs: 30,
  });
  const a = mk(), b = mk(); const got = [];
  const t0 = Date.now();
  const off = await b.subscribe(room, (p) => got.push(p));
  await a.publish(room, 'UCB1.subito');
  await wait(20);
  assert.ok(Date.now() - t0 < 110, 'non deve aspettare gli altri broker: ' + (Date.now() - t0) + ' ms');
  assert.deepEqual(got, ['UCB1.subito']);
  await wait(200);                    // il broker lento si aggiunge con le sue sottoscrizioni
  assert.equal(b.aliveClients(), 2);
  vivo.dropAll();
  await a.publish(room, 'UCB1.dal-lento');
  await wait(20);
  assert.ok(got.includes('UCB1.dal-lento'), 'il broker arrivato dopo deve consegnare');
  off(); a.close(); b.close();
});

await check('nessun broker raggiungibile: errore chiaro; chiusura durante l\'attesa: niente blocco', async () => {
  const mk = (ms) => new PublicBusTransport({ brokers: ['wss://x.test/mqtt'], wsFactory: () => ({ send() {}, close() {} }), connectTimeoutMs: ms });
  await assert.rejects(() => mk(40).ready(), /nessun broker/);
  const t = mk(5000); const p = t.ready(); setTimeout(() => t.close(), 20);
  const t0 = Date.now(); await assert.rejects(() => p, /chiuso/); assert.ok(Date.now() - t0 < 500);
});

await check('due ascolti insieme sulla stessa stanza aspettano la stessa conferma', async () => {
  const t = makeTransport(); const o = makeTransport(); const got = [];
  await Promise.all([t.subscribe('6'.repeat(32), () => got.push(1)), t.subscribe('6'.repeat(32), () => got.push(2))]);
  await o.publish('6'.repeat(32), 'UCB1.x'); await wait(20);
  assert.deepEqual(got.sort(), [1, 2]); t.close(); o.close();
});

console.log(`\n${passed} test passati, ${failed} falliti`);
process.exit(failed ? 1 : 0);
