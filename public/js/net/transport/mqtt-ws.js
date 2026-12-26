/**
 * UrielChat — client MQTT 3.1.1 minimale su WebSocket (zero dipendenze).
 *
 * PERCHÉ SCRITTO A MANO: serve solo il sottoinsieme che ci interessa
 * (CONNECT/SUBSCRIBE/PUBLISH QoS 0/PING/DISCONNECT) e vogliamo che l'app
 * resti senza dipendenze e senza build step. Il framing MQTT è semplice e
 * qui è isolato in funzioni PURE (`encode*`/`decode*`), quindi testabile in
 * Node senza socket.
 *
 * NOTA DI SICUREZZA: questo modulo è un trasporto MUTO. Non cifra nulla:
 * i payload che gli passiamo sono già buste cifrate end-to-end (vedi
 * net/envelope.js). Mai usarlo per dati in chiaro: i broker pubblici sono
 * condivisi e chiunque può iscriversi a un topic.
 *
 * Il costruttore accetta `wsFactory` per iniettare una WebSocket finta nei
 * test: in produzione è `new WebSocket(url, 'mqtt')`.
 */

export const PACKET = Object.freeze({
  CONNECT: 1, CONNACK: 2, PUBLISH: 3,
  SUBSCRIBE: 8, SUBACK: 9, UNSUBSCRIBE: 10, UNSUBACK: 11,
  PINGREQ: 12, PINGRESP: 13, DISCONNECT: 14,
});

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/* ---------- primitive (pure, testabili) ---------- */

/** Remaining length MQTT: intero a 7 bit per byte, fino a 4 byte. */
export function encodeVarint(n) {
  if (!Number.isInteger(n) || n < 0 || n > 268435455) throw new RangeError('varint fuori range');
  const out = [];
  let value = n;
  do {
    let byte = value % 128;
    value = Math.floor(value / 128);
    if (value > 0) byte |= 0x80;
    out.push(byte);
  } while (value > 0);
  return Uint8Array.from(out);
}

export function decodeVarint(bytes, offset = 0) {
  let value = 0;
  let mult = 1;
  let i = offset;
  for (let count = 0; count < 4; count++) {
    if (i >= bytes.length) throw new RangeError('varint troncato');
    const byte = bytes[i++];
    value += (byte & 0x7f) * mult;
    if ((byte & 0x80) === 0) return { value, size: i - offset };
    mult *= 128;
  }
  throw new RangeError('varint troppo lungo');
}

function u16(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff) throw new RangeError('u16 fuori range');
  return Uint8Array.of((n >> 8) & 0xff, n & 0xff);
}

function readU16(bytes, offset) {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

/** stringa MQTT = lunghezza (u16) + UTF-8 */
function mqttString(s) {
  const body = textEncoder.encode(String(s));
  if (body.length > 0xffff) throw new RangeError('stringa MQTT troppo lunga');
  return join(u16(body.length), body);
}

function join(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

function frame(type, flags, body) {
  return join(Uint8Array.of((type << 4) | (flags & 0x0f)), encodeVarint(body.length), body);
}

/* ---------- pacchetti in uscita ---------- */

/** CONNECT: protocollo MQTT, level 4, clean session, client id. */
export function encodeConnect(clientId, keepAliveSec = 30) {
  const variableHeader = join(
    mqttString('MQTT'),
    Uint8Array.of(0x04, 0x02),          // level 4, clean session
    u16(keepAliveSec),
  );
  return frame(PACKET.CONNECT, 0, join(variableHeader, mqttString(clientId)));
}

/** SUBSCRIBE QoS 0 su un topic. */
export function encodeSubscribe(packetId, topic) {
  return frame(PACKET.SUBSCRIBE, 0x02, join(u16(packetId), mqttString(topic), Uint8Array.of(0x00)));
}

/** UNSUBSCRIBE su un topic. */
export function encodeUnsubscribe(packetId, topic) {
  return frame(PACKET.UNSUBSCRIBE, 0x02, join(u16(packetId), mqttString(topic)));
}

/** PUBLISH QoS 0 (niente packet id, niente ack). */
export function encodePublish(topic, payload) {
  const bytes = payload instanceof Uint8Array ? payload : textEncoder.encode(String(payload));
  return frame(PACKET.PUBLISH, 0x00, join(mqttString(topic), bytes));
}

export function encodePingreq() { return Uint8Array.of(0xc0, 0x00); }
export function encodeDisconnect() { return Uint8Array.of(0xe0, 0x00); }

/* ---------- pacchetti in ingresso ---------- */

/**
 * Estrae tutti i pacchetti completi dal buffer. Ritorna `{ packets, rest }`:
 * `rest` sono i byte di un pacchetto ancora incompleto, da riaccodare.
 *
 * `maxPacket`: un broker ostile potrebbe dichiarare una lunghezza enorme e
 * poi mandare i byte col contagocce, facendo crescere il buffer senza fine.
 * Oltre il tetto si lancia: il chiamante chiude la connessione.
 */
export function parsePackets(bytes, maxPacket = 64 * 1024) {
  const packets = [];
  let off = 0;
  for (;;) {
    if (off >= bytes.length) break;
    const header = bytes[off];
    let length;
    try {
      length = decodeVarint(bytes, off + 1);
    } catch (err) {
      // troncato = aspetto altri byte; troppo lungo = flusso corrotto (se lo
      // trattassi come "incompleto" il buffer crescerebbe senza fine)
      if (err.message === 'varint troppo lungo') throw err;
      break;                                   // header incompleto
    }
    if (length.value > maxPacket) throw new RangeError('pacchetto MQTT troppo grande');
    const start = off + 1 + length.size;
    if (start + length.value > bytes.length) break;   // corpo incompleto
    packets.push({
      type: (header >> 4) & 0x0f,
      flags: header & 0x0f,
      body: bytes.slice(start, start + length.value),
    });
    off = start + length.value;
  }
  return { packets, rest: bytes.slice(off) };
}

export function decodeConnack(body) {
  if (body.length < 2) throw new RangeError('CONNACK troncato');
  return { sessionPresent: (body[0] & 0x01) === 1, returnCode: body[1] };
}

export function decodeSuback(body) {
  if (body.length < 3) throw new RangeError('SUBACK troncato');
  return { packetId: readU16(body, 0), granted: Array.from(body.slice(2)) };
}

export function decodePublish(body, flags = 0) {
  if (body.length < 2) throw new RangeError('PUBLISH troncato');
  const topicLen = readU16(body, 0);
  const qos = (flags >> 1) & 0x03;
  const pidLen = qos > 0 ? 2 : 0;
  if (2 + topicLen + pidLen > body.length) throw new RangeError('PUBLISH topic troncato');
  return {
    topic: textDecoder.decode(body.slice(2, 2 + topicLen)),
    payload: body.slice(2 + topicLen + pidLen),
  };
}

/* ---------- client ---------- */

/**
 * Client MQTT 3.1.1 su WebSocket, QoS 0, clean session.
 * - `connect()` risolve al CONNACK con codice 0.
 * - `subscribe(topic, cb)` risolve al SUBACK e restituisce la funzione di off.
 * - `publish(topic, payload)` invia (stringa o Uint8Array).
 * - `close()` invia DISCONNECT e chiude.
 */
export class MqttWsClient {
  constructor(url, {
    clientId, keepAliveSec = 30, wsFactory, connectTimeoutMs = 8000, subTimeoutMs = 8000,
    livenessGraceMs = 5000, minPingMs = 5000,
  } = {}) {
    if (typeof url !== 'string' || !/^wss:\/\//i.test(url)) {
      throw new Error('broker MQTT non valido (serve wss://)');
    }
    this.url = url;
    if (!clientId) {
      const rnd = new Uint8Array(8);
      crypto.getRandomValues(rnd);
      clientId = 'uc-' + Array.from(rnd, (b) => b.toString(16).padStart(2, '0')).join('');
    }
    this.clientId = clientId;
    this.keepAliveSec = keepAliveSec;
    this.wsFactory = wsFactory || ((u, proto) => new WebSocket(u, proto));
    this.connectTimeoutMs = connectTimeoutMs;
    this.subTimeoutMs = subTimeoutMs;
    // Vitalità del socket. Un WebSocket può restare "half-open": la PWA va in
    // background, i timer vengono rallentati, il broker ci considera morti e ci
    // scarta — ma il browser NON emette `onclose`. Senza questo controllo
    // `connected` resterebbe true per sempre: si pubblicherebbe nel vuoto
    // (chiamate in timeout) e il watchdog crederebbe l'ascolto sano.
    this.livenessGraceMs = livenessGraceMs;
    this.minPingMs = minPingMs;
    this.lastInboundAt = 0;

    this.socket = null;
    this.buffer = new Uint8Array(0);
    this.nextPacketId = 1;
    this.handlers = new Map();     // topic -> Set<fn>
    this.pendingSubs = new Map();  // packetId -> { resolve, reject, timer }
    this.subAcks = new Map();      // topic -> conferma (SUBACK) ancora attesa
    this.pingTimer = null;
    this.closed = false;
    this.connected = false;
    this.onClose = null;
  }

  connect() {
    return new Promise((resolve, reject) => {
      let settled = false;
      const fail = (err) => { if (!settled) { settled = true; reject(err); } };
      const ok = () => { if (!settled) { settled = true; resolve(); } };

      let socket;
      try {
        socket = this.wsFactory(this.url, 'mqtt');
      } catch (err) {
        fail(err);
        return;
      }
      this.socket = socket;
      try { socket.binaryType = 'arraybuffer'; } catch { /* alcuni fake non lo hanno */ }

      const timer = setTimeout(() => {
        this._abort();
        fail(new Error('timeout connessione broker (nessuna risposta a CONNECT)'));
      }, this.connectTimeoutMs);

      socket.onopen = () => {
        try {
          socket.send(encodeConnect(this.clientId, this.keepAliveSec));
        } catch (err) {
          clearTimeout(timer);
          fail(err);
        }
      };
      socket.onerror = () => { /* l'onclose porta il motivo */ };
      socket.onclose = (ev) => {
        clearTimeout(timer);
        this._cleanup();
        // chiudersi PRIMA del CONNACK è un fallimento, non un timeout muto:
        // tipicamente è la CSP a bloccare la connessione (connect-src)
        const why = ev && ev.code ? ' (codice ' + ev.code + (ev.reason ? ': ' + ev.reason : '') + ')' : '';
        fail(new Error('connessione al broker chiusa prima della conferma' + why));
        if (this.onClose) this.onClose();
      };
      socket.onmessage = (ev) => {
        let bytes;
        if (ev.data instanceof ArrayBuffer) bytes = new Uint8Array(ev.data);
        else if (ev.data instanceof Uint8Array) bytes = ev.data;
        else if (ev.data?.buffer) bytes = new Uint8Array(ev.data.buffer);
        else return;
        this._ingest(bytes, (packet) => this._handle(packet, ok, fail, timer));
      };
    });
  }

  /** Iscrive `cb` al topic (QoS 0). Ritorna la funzione di off. */
  async subscribe(topic, cb) {
    if (!this.connected) throw new Error('MQTT non connesso: sottoscrizione impossibile');
    const key = String(topic);
    const alreadySub = this.handlers.has(key) && this.handlers.get(key).size > 0;
    if (!this.handlers.has(key)) this.handlers.set(key, new Set());
    this.handlers.get(key).add(cb);

    if (!alreadySub && this.socket) {
      const id = this.nextPacketId;
      this.nextPacketId = (this.nextPacketId % 0xffff) + 1;
      const ack = new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this.pendingSubs.delete(id);
          reject(new Error('timeout SUBACK'));
        }, this.subTimeoutMs);
        this.pendingSubs.set(id, { resolve, reject, timer });
      });
      ack.catch(() => {});
      this.subAcks.set(key, ack);
      try { this.socket.send(encodeSubscribe(id, key)); } catch (err) { this.pendingSubs.get(id)?.reject(err); }
    }
    // chi si aggiunge a un'iscrizione in corso ne aspetta la stessa conferma
    const ack = this.subAcks.get(key);
    if (ack) {
      try {
        await ack;
      } catch (err) {
        const set = this.handlers.get(key);
        if (set) { set.delete(cb); if (!set.size) this.handlers.delete(key); }
        throw err;
      } finally {
        if (this.subAcks.get(key) === ack) this.subAcks.delete(key);
      }
    }
    return () => this.unsubscribe(key, cb);
  }

  /**
   * Il client è "vivo" solo se il broker ci ha dato segni di vita entro la
   * finestra di keepalive (più un margine). Un socket half-open NON è vivo:
   * va chiuso e riconnesso, altrimenti i messaggi finiscono nel vuoto.
   */
  isAlive(now = Date.now()) {
    if (!this.connected || !this.socket || this.closed) return false;
    if (!this.lastInboundAt) return true;   // connesso ora: si attende il primo segnale
    return (now - this.lastInboundAt) < (this.keepAliveSec * 1000 * 1.5 + this.livenessGraceMs);
  }

  publish(topic, payload) {
    if (!this.isAlive()) throw new Error('MQTT non connesso');
    this.socket.send(encodePublish(topic, payload));
  }

  /** Rimuove un handler locale e invia UNSUBSCRIBE se era l'ultimo sul topic. */
  unsubscribe(topic, cb) {
    const key = String(topic);
    const set = this.handlers.get(key);
    if (!set) return;
    set.delete(cb);
    if (!set.size) {
      this.handlers.delete(key);
      if (this.connected && this.socket) {
        const id = this.nextPacketId;
        this.nextPacketId = (this.nextPacketId % 0xffff) + 1;
        try { this.socket.send(encodeUnsubscribe(id, key)); } catch { /* best effort */ }
      }
    }
  }

  close() {
    this.closed = true;
    try { if (this.socket && this.connected) this.socket.send(encodeDisconnect()); } catch { /* best effort */ }
    this._abort();
  }

  /* ---------- interni ---------- */

  _handle(packet, ok, fail, timer) {
    if (packet.type === PACKET.CONNACK) {
      let ack;
      try { ack = decodeConnack(packet.body); } catch { return; }
      clearTimeout(timer);
      if (ack.returnCode !== 0) {
        fail(new Error('broker ha rifiutato la connessione (codice ' + ack.returnCode + ')'));
        return;
      }
      this.connected = true;
      this._startPing();
      ok();
      return;
    }
    if (packet.type === PACKET.SUBACK) {
      let ack;
      try { ack = decodeSuback(packet.body); } catch { return; }
      const pending = this.pendingSubs.get(ack.packetId);
      if (!pending) return;
      clearTimeout(pending.timer);
      this.pendingSubs.delete(ack.packetId);
      if (ack.granted[0] === 0x80) pending.reject(new Error('subscribe rifiutata dal broker'));
      else pending.resolve();
      return;
    }
    if (packet.type === PACKET.PUBLISH) {
      let msg;
      try { msg = decodePublish(packet.body, packet.flags); } catch { return; }
      const set = this.handlers.get(msg.topic);
      if (set) for (const fn of set) { try { fn(msg.payload); } catch { /* handler ostile */ } }
    }
  }

  _ingest(bytes, onPacket) {
    // qualsiasi byte dal broker (anche un PINGRESP) prova che il socket è vivo
    this.lastInboundAt = Date.now();
    this.buffer = join(this.buffer, bytes);
    let parsed;
    try {
      parsed = parsePackets(this.buffer);
    } catch {
      // flusso incomprensibile o pacchetto impossibile: meglio chiudere
      this._abort();
      if (this.onClose) this.onClose();
      return;
    }
    this.buffer = parsed.rest;
    for (const packet of parsed.packets) onPacket(packet);
  }

  _startPing() {
    if (this.pingTimer) return;
    // metà del keepalive: ben dentro la finestra del broker
    this.pingTimer = setInterval(() => {
      // 1) se il socket è morto (half-open) chiudilo: `onClose` fa riconnettere
      //    il trasporto e ripristinare le sottoscrizioni;
      if (!this.isAlive()) { this._abort(); if (this.onClose) this.onClose(); return; }
      // 2) altrimenti chiedi al broker un segno di vita
      try { if (this.socket && this.connected) this.socket.send(encodePingreq()); } catch { /* best effort */ }
    }, Math.max(this.minPingMs, (this.keepAliveSec * 1000) / 2));
    if (typeof this.pingTimer?.unref === 'function') this.pingTimer.unref();
  }

  _cleanup() {
    this.connected = false;
    if (this.pingTimer) { clearInterval(this.pingTimer); this.pingTimer = null; }
    for (const [, pending] of this.pendingSubs) {
      clearTimeout(pending.timer);
      pending.reject(new Error('connessione chiusa'));
    }
    this.pendingSubs.clear();
  }

  _abort() {
    this._cleanup();
    try { this.socket?.close(); } catch { /* già chiuso */ }
    this.socket = null;
  }
}


