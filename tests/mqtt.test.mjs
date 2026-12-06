/**
 * Test del client MQTT minimale (public/js/net/transport/mqtt-ws.js).
 *
 * Due livelli: le funzioni di FRAMING sono pure e si verificano byte per byte;
 * il CLIENT si verifica contro un socket finto che fa da mini-broker, così non
 * serve alcuna rete (i test restano deterministici e offline).
 */
import { strict as assert } from 'node:assert';
import {
  MqttWsClient, PACKET,
  encodeVarint, decodeVarint, encodeConnect, encodeSubscribe, encodePublish,
  parsePackets, decodeConnack, decodeSuback, decodePublish,
} from '../public/js/net/transport/mqtt-ws.js';

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

const decoder = new TextDecoder();

/* ---------- framing ---------- */

await check('varint: round-trip sui limiti di 1..4 byte', () => {
  for (const n of [0, 1, 127, 128, 16383, 16384, 2097151, 2097152, 268435455]) {
    const enc = encodeVarint(n);
    const dec = decodeVarint(enc, 0);
    assert.equal(dec.value, n, 'valore ' + n);
    assert.equal(dec.size, enc.length, 'dimensione ' + n);
  }
});

await check('varint: rifiuta valori fuori range', () => {
  assert.throws(() => encodeVarint(-1), /range/);
  assert.throws(() => encodeVarint(268435456), /range/);
});

await check('varint: rifiuta buffer troncato', () => {
  assert.throws(() => decodeVarint(Uint8Array.of(0x80), 0), /troncato/);
});

await check('CONNECT: protocollo, livello, clean session, client id', () => {
  const bytes = encodeConnect('uc-test', 45);
  const { packets, rest } = parsePackets(bytes);
  assert.equal(rest.length, 0);
  assert.equal(packets.length, 1);
  assert.equal(packets[0].type, PACKET.CONNECT);
  const body = packets[0].body;
  assert.equal(decoder.decode(body.slice(2, 6)), 'MQTT');
  assert.equal(body[6], 0x04);           // protocol level 4
  assert.equal(body[7], 0x02);           // clean session
  assert.equal((body[8] << 8) | body[9], 45);
  assert.equal(decoder.decode(body.slice(12)), 'uc-test');
});

await check('PUBLISH: encode -> decode conserva topic e payload', () => {
  const bytes = encodePublish('urielchat/v1/abc', 'UCB1.payload');
  const { packets } = parsePackets(bytes);
  assert.equal(packets[0].type, PACKET.PUBLISH);
  const msg = decodePublish(packets[0].body);
  assert.equal(msg.topic, 'urielchat/v1/abc');
  assert.equal(decoder.decode(msg.payload), 'UCB1.payload');
});

await check('parsePackets: pacchetto spezzato in due frame', () => {
  const full = encodePublish('t', 'ciao-mondo');
  const a = full.slice(0, 5);
  const b = full.slice(5);
  const first = parsePackets(a);
  assert.equal(first.packets.length, 0);
  assert.equal(first.rest.length, 5);
  const second = parsePackets(Uint8Array.from([...first.rest, ...b]));
  assert.equal(second.packets.length, 1);
  assert.equal(decoder.decode(decodePublish(second.packets[0].body).payload), 'ciao-mondo');
});

await check('CONNACK/SUBACK: decodifica', () => {
  assert.deepEqual(decodeConnack(Uint8Array.of(0x00, 0x00)), { sessionPresent: false, returnCode: 0 });
  const sub = decodeSuback(Uint8Array.of(0x00, 0x07, 0x00));
  assert.equal(sub.packetId, 7);
  assert.deepEqual(sub.granted, [0]);
});

await check('anti-abuso: pacchetto dichiarato oltre il tetto -> errore', () => {
  // remaining length = 0x7F + 0x7F*128 + 7*16384 > 64 KB
  const hostile = Uint8Array.of(0x30, 0xff, 0xff, 0x07);
  assert.throws(() => parsePackets(hostile), /troppo grande/);
});

/* ---------- client contro un mini-broker finto ---------- */

function fakeSocket(sentPackets, deliverRef) {
  const socket = {
    binaryType: 'arraybuffer',
    sent: [],
    send(bytes) {
      socket.sent.push(bytes);
      sentPackets(bytes);
    },
    close() { socket.closed = true; },
  };
  deliverRef.socket = socket;
  return socket;
}

function deliver(ref, bytes) { ref.socket.onmessage?.({ data: bytes }); }

await check('client: connect -> CONNACK, subscribe -> SUBACK, publish consegnato', async () => {
  const ref = {};
  const received = [];
  let socket;
  const broker = (bytes) => {
    const { packets } = parsePackets(bytes);
    for (const p of packets) {
      if (p.type === PACKET.CONNECT) {
        queueMicrotask(() => deliver(ref, Uint8Array.of(0x20, 0x02, 0x00, 0x00)));
      } else if (p.type === PACKET.SUBSCRIBE) {
        const pid = (p.body[0] << 8) | p.body[1];
        queueMicrotask(() => deliver(ref, Uint8Array.of(0x90, 0x03, (pid >> 8) & 0xff, pid & 0xff, 0x00)));
      }
    }
  };
  socket = fakeSocket(broker, ref);
  const client = new MqttWsClient('wss://broker.test/mqtt', {
    wsFactory: () => { queueMicrotask(() => socket.onopen?.()); return socket; },
  });

  await client.connect();
  assert.equal(client.connected, true);

  const off = await client.subscribe('urielchat/v1/room', (payload) => received.push(decoder.decode(payload)));
  client.publish('urielchat/v1/room', 'UCB1.busta');

  // il broker ci rimanda una busta: il handler la riceve
  deliver(ref, encodePublish('urielchat/v1/room', 'UCB1.risposta'));
  assert.deepEqual(received, ['UCB1.risposta']);

  off();
  deliver(ref, encodePublish('urielchat/v1/room', 'UCB1.dopo-off'));
  assert.deepEqual(received, ['UCB1.risposta'], 'nessuna consegna dopo off');

  client.close();
  assert.equal(socket.closed, true);
});

await check('client: rifiuta broker non wss', () => {
  assert.throws(() => new MqttWsClient('ws://in chiaro'), /wss/);
});

await check('client: CONNACK con codice di errore -> reject', async () => {
  const ref = {};
  let socket;
  const broker = (bytes) => {
    const { packets } = parsePackets(bytes);
    if (packets[0]?.type === PACKET.CONNECT) {
      queueMicrotask(() => deliver(ref, Uint8Array.of(0x20, 0x02, 0x00, 0x05)));
    }
  };
  socket = fakeSocket(broker, ref);
  const client = new MqttWsClient('wss://broker.test/mqtt', {
    wsFactory: () => { queueMicrotask(() => socket.onopen?.()); return socket; },
  });
  await assert.rejects(() => client.connect(), /rifiutato/);
});

await check('client: chiusura prima della conferma -> reject con il motivo (non un timeout muto)', async () => {
  const ref = {};
  let socket;
  socket = fakeSocket(() => { /* il "broker" non risponde */ }, ref);
  const client = new MqttWsClient('wss://broker.test/mqtt', {
    connectTimeoutMs: 5000,
    wsFactory: () => { queueMicrotask(() => socket.onopen?.()); return socket; },
  });
  const pending = client.connect();
  await new Promise((r) => setTimeout(r, 20));
  socket.onclose?.({ code: 1006, reason: 'bloccata dalla CSP' });
  await assert.rejects(() => pending, /chiusa prima della conferma/);
});

console.log(`\n${passed} test passati, ${failed} falliti`);
process.exit(failed ? 1 : 0);
