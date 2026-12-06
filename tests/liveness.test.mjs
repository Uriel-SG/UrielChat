/**
 * Test di VITALITÀ del trasporto (bug reale segnalato dall'utente).
 *
 * SINTOMO: le chiamate fra contatti salvati andavano in timeout e le notifiche
 * non arrivavano, pur con l'app aperta; si sistemava solo ricaricando la pagina.
 *
 * CAUSA: un WebSocket può restare "half-open" — la PWA va in background, i
 * timer vengono rallentati e il broker ci scarta — SENZA che il browser emetta
 * `onclose`. Il client restava quindi `connected = true` per sempre e:
 *  - `publish()` non lanciava su un socket morto: lo squillo finiva nel vuoto
 *    (da qui il timeout, senza alcun errore visibile);
 *  - `aliveClients()` contava quel socket morto: il watchdog credeva l'ascolto
 *    sano e non riparava nulla (da qui le notifiche perse).
 *
 * Questi test FALLIREBBERO con il codice precedente: `isAlive()` non esisteva e
 * client/trasporto si dichiaravano vivi all'infinito.
 */
import { strict as assert } from 'node:assert';
import {
  MqttWsClient, PACKET, parsePackets, decodePublish,
} from '../public/js/net/transport/mqtt-ws.js';
import { PublicBusTransport, topicFor } from '../public/js/net/transport/public-bus.js';

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

const decoder = new TextDecoder();
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, ms = 6000) {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { if (await fn()) return true; await wait(50); }
  return false;
}

/** Valori corti: i test non devono aspettare i tempi reali (30 s di keepalive). */
const FAST = { keepAliveSec: 1, livenessGraceMs: 50, minPingMs: 50 };

/**
 * Broker MQTT minimale in memoria.
 * `halfOpenAll()` rende i socket dei "pozzi neri": `send` ignorato e nessuna
 * consegna — esattamente ciò che accade quando il broker ci ha già scartati ma
 * il browser non ha ancora emesso `onclose`.
 */
class Hub {
  constructor() { this.conns = new Set(); this.subs = new Map(); }

  connect() {
    const conn = { dead: false };
    const socket = {
      binaryType: 'arraybuffer',
      send: (bytes) => { if (!conn.dead) this.#onSend(conn, bytes); },
      close: () => { this.conns.delete(conn); },
    };
    conn.socket = socket;
    this.conns.add(conn);
    queueMicrotask(() => socket.onopen?.());
    return socket;
  }

  /** Tutti i socket diventano silenziosi, senza chiudersi. */
  halfOpenAll() { for (const conn of this.conns) conn.dead = true; }

  #deliver(conn, bytes) {
    if (conn.dead) return;
    conn.socket.onmessage?.({ data: bytes });
  }

  #onSend(conn, bytes) {
    for (const packet of parsePackets(bytes).packets) {
      if (packet.type === PACKET.CONNECT) {
        this.#deliver(conn, Uint8Array.of(0x20, 0x02, 0x00, 0x00));
      } else if (packet.type === PACKET.SUBSCRIBE) {
        const pid = (packet.body[0] << 8) | packet.body[1];
        const len = (packet.body[2] << 8) | packet.body[3];
        const topic = decoder.decode(packet.body.slice(4, 4 + len));
        if (!this.subs.has(topic)) this.subs.set(topic, new Set());
        this.subs.get(topic).add(conn);
        this.#deliver(conn, Uint8Array.of(0x90, 0x03, (pid >> 8) & 0xff, pid & 0xff, 0x00));
      } else if (packet.type === PACKET.PUBLISH) {
        const { topic } = decodePublish(packet.body);
        for (const peer of this.subs.get(topic) || []) {
          if (peer !== conn) this.#deliver(peer, bytes);
        }
      } else if (packet.type === PACKET.PINGREQ) {
        this.#deliver(conn, Uint8Array.of(0xd0, 0x00));   // PINGRESP
      }
    }
  }
}

const ROOM_A = 'a'.repeat(32);
const ROOM_B = 'b'.repeat(32);

await check('half-open: il client NON si dichiara vivo e chiude (per far riconnettere)', async () => {
  const hub = new Hub();
  const client = new MqttWsClient('wss://hub.test/mqtt', { wsFactory: () => hub.connect(), ...FAST });
  let chiusure = 0;
  client.onClose = () => { chiusure++; };

  await client.connect();
  assert.equal(typeof client.isAlive, 'function', 'il client deve esporre isAlive()');
  assert.equal(client.isAlive(), true, 'appena connesso (CONNACK ricevuto) è vivo');

  hub.halfOpenAll();   // silenzio: nessun onclose, nessun PINGRESP
  assert.ok(await waitFor(() => !client.isAlive(), 5000),
    'un socket che non risponde più non deve risultare vivo');
  // la chiusura automatica avviene al tick del ping successivo alla scadenza:
  // è il momento in cui il trasporto scopre il guasto e riconnette
  assert.ok(await waitFor(() => chiusure >= 1, 5000),
    'onClose deve scattare: è ciò che fa riparare il trasporto');

  assert.throws(() => client.publish(topicFor(ROOM_A), 'ciao'), /non connesso/,
    'pubblicare su un canale morto deve FALLIRE, non sparire nel vuoto');
});

await check('la sottoscrizione su un client non connesso fallisce (niente finta iscrizione)', async () => {
  const hub = new Hub();
  const client = new MqttWsClient('wss://hub.test/mqtt', { wsFactory: () => hub.connect(), ...FAST });
  await assert.rejects(() => client.subscribe(topicFor(ROOM_A), () => {}), /non connesso/);
  assert.equal(client.isAlive(), false);
});

await check('bus: un broker che tace non passa per sano e la consegna riprende da sola', async () => {
  const hub = new Hub();
  const opts = {
    brokers: ['wss://hub.test/mqtt'],
    wsFactory: () => hub.connect(),
    reconnectDelayMs: 30,
    ...FAST,
  };
  const A = new PublicBusTransport(opts);
  const B = new PublicBusTransport(opts);
  const visti = [];
  const off = await B.subscribe(ROOM_B, (msg) => visti.push(msg));

  await A.publish(ROOM_B, 'prima');
  assert.ok(await waitFor(() => visti.includes('prima'), 3000), 'il canale deve funzionare prima del guasto');
  assert.equal(A.isHealthy(), true);

  // istantanea del client: verifica la morte del socket anche dopo che il
  // trasporto lo ha già sostituito
  const socketMorto = A.clients[0].client;
  hub.halfOpenAll();

  assert.ok(await waitFor(() => !socketMorto.isAlive(), 5000),
    'il socket silenzioso deve risultare morto');
  assert.ok(await waitFor(() => A.isHealthy() && B.isHealthy(), 8000),
    'il trasporto deve ripararsi da sé, da entrambi i lati');
  assert.equal(A.clients.filter(({ client }) => !client.isAlive()).length, 0,
    'non devono restare client morti in elenco');

  await A.publish(ROOM_B, 'dopo');
  assert.ok(await waitFor(() => visti.includes('dopo'), 5000),
    'dopo la riparazione il messaggio deve arrivare di nuovo');

  off(); A.close(); B.close();
});

await check('trasporto chiuso: isHealthy() è falso', async () => {
  const hub = new Hub();
  const A = new PublicBusTransport({
    brokers: ['wss://hub.test/mqtt'], wsFactory: () => hub.connect(), ...FAST,
  });
  await A.ready();
  assert.equal(A.isHealthy(), true);
  A.close();
  assert.equal(A.isHealthy(), false);
  assert.equal(A.aliveClients(), 0);
});

console.log(`\nliveness: ${passed} passati, ${failed} falliti`);
if (failed) process.exit(1);
