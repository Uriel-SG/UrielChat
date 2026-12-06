/**
 * UrielChat — trasporto rendezvous decentralizzato su Nostr Relays (NIP-01).
 *
 * Usa eventi effimeri kind 20420 firmati con chiave secp256k1 monouso per evento:
 * nessun account, nessuna persistenza sui relay, nessun prefisso globale statico.
 * Tutti i contenuti restano buste ECIES UCB2 cifrate end-to-end.
 */
import { enc, toHex, sha256 } from '../../crypto/util.js';
import { getPublicKey, signSchnorr } from '../../crypto/schnorr-secp256k1.js';

export const NOSTR_KIND = 20420;
export const DEFAULT_NOSTR_RELAYS = [
  'wss://relay.damus.io',
  'wss://nos.lol',
  'wss://relay.primal.net',
];

async function roomTag(roomId) {
  if (!/^[a-f0-9]{32}$/.test(String(roomId))) throw new Error('id stanza non valido');
  return toHex(await sha256(enc.encode('n:' + roomId)));
}

async function buildEvent(tag64, content) {
  const priv = crypto.getRandomValues(new Uint8Array(32));
  const pubkey = toHex(getPublicKey(priv));
  const created_at = Math.floor(Date.now() / 1000);
  const tags = [['p', tag64]];
  const serialized = JSON.stringify([0, pubkey, created_at, NOSTR_KIND, tags, content]);
  const idBytes = await sha256(enc.encode(serialized));
  const id = toHex(idBytes);
  const sig = toHex(await signSchnorr(idBytes, priv));
  priv.fill(0);
  return { id, pubkey, created_at, kind: NOSTR_KIND, tags, content, sig };
}

export class NostrTransport {
  constructor({
    relays = DEFAULT_NOSTR_RELAYS,
    wsFactory = (u) => new WebSocket(u),
    connectTimeoutMs = 8000,
  } = {}) {
    this.relays = [...relays];
    this.wsFactory = wsFactory;
    this.connectTimeoutMs = connectTimeoutMs;
    this.sockets = new Map();     // url -> ws
    this.subs = new Map();        // subId -> { tag64, cb }
    this.seenIds = new Set();
    this.closed = false;
    this.republishMs = 3000;
  }

  aliveCount() {
    let n = 0;
    for (const ws of this.sockets.values()) if (ws.readyState === 1) n++;
    return n;
  }

  isHealthy() { return !this.closed && this.aliveCount() > 0; }

  async ready() {
    if (this.closed) throw new Error('trasporto chiuso');
    if (this.aliveCount() > 0) return this.aliveCount();
    await Promise.all(this.relays.map((u) => this._connectOne(u)));
    if (this.aliveCount() === 0) throw new Error('nessun relay Nostr raggiungibile');
    return this.aliveCount();
  }

  _connectOne(url) {
    if (this.sockets.get(url)?.readyState === 1) return Promise.resolve();
    return new Promise((resolve) => {
      let ws;
      try { ws = this.wsFactory(url); } catch { resolve(); return; }
      let settled = false;
      const done = () => { if (!settled) { settled = true; clearTimeout(t); resolve(); } };
      const t = setTimeout(() => { try { ws.close(); } catch {} done(); }, this.connectTimeoutMs);
      ws.onopen = () => {
        if (this.closed) { try { ws.close(); } catch {} done(); return; }
        this.sockets.set(url, ws);
        for (const [subId, { tag64 }] of this.subs) this._sendReq(ws, subId, tag64);
        done();
      };
      ws.onmessage = (ev) => this._onMessage(ev.data);
      ws.onclose = () => { this.sockets.delete(url); done(); };
      ws.onerror = () => { /* onclose pulisce */ };
    });
  }

  _sendReq(ws, subId, tag64) {
    try {
      const since = Math.floor(Date.now() / 1000) - 300;
      ws.send(JSON.stringify(['REQ', subId, { kinds: [NOSTR_KIND], '#p': [tag64], since }]));
    } catch {}
  }

  _onMessage(raw) {
    let msg;
    try { msg = JSON.parse(String(raw)); } catch { return; }
    if (!Array.isArray(msg) || msg[0] !== 'EVENT' || msg.length < 3) return;
    const [, subId, ev] = msg;
    if (!ev || typeof ev.content !== 'string' || typeof ev.id !== 'string') return;
    if (this.seenIds.has(ev.id)) return;
    this.seenIds.add(ev.id);
    if (this.seenIds.size > 2000) this.seenIds.delete(this.seenIds.values().next().value);
    const sub = this.subs.get(subId);
    if (sub) { try { sub.cb(ev.content); } catch {} }
  }

  async publish(roomId, payload) {
    await this.ready();
    const tag64 = await roomTag(roomId);
    const ev = await buildEvent(tag64, String(payload));
    const frame = JSON.stringify(['EVENT', ev]);
    let sent = 0;
    for (const ws of this.sockets.values()) {
      if (ws.readyState !== 1) continue;
      try { ws.send(frame); sent++; } catch {}
    }
    if (!sent) throw new Error('nessun relay Nostr pronto per l\'invio');
  }

  async subscribe(roomId, cb) {
    const tag64 = await roomTag(roomId);
    await this.ready();
    const subId = 'uc-' + toHex(crypto.getRandomValues(new Uint8Array(8)));
    this.subs.set(subId, { tag64, cb });
    for (const ws of this.sockets.values()) {
      if (ws.readyState === 1) this._sendReq(ws, subId, tag64);
    }
    return () => {
      this.subs.delete(subId);
      const frame = JSON.stringify(['CLOSE', subId]);
      for (const ws of this.sockets.values()) {
        if (ws.readyState === 1) try { ws.send(frame); } catch {}
      }
    };
  }

  close() {
    this.closed = true;
    for (const ws of this.sockets.values()) { try { ws.close(); } catch {} }
    this.sockets.clear();
    this.subs.clear();
  }
}
