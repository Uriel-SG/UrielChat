/**
 * UrielChat — DataChannel virtuale su WebSocket (modalità compatibile Tor / no-WebRTC).
 *
 * Implementa lo stesso contratto usato da main.js e channel.js su RTCDataChannel
 * (`readyState`, `send()`, `close()`, `EventTarget` open/message/close/error),
 * trasportando esclusivamente frame Double Ratchet + AES-256-GCM su una stanza
 * effimera WSS (es. wss://wake.urielsec.com/ws/:roomId con `live: true`).
 */

import { enc, toHex, sha256 } from '../crypto/util.js';

const MAX_SEEN = 2048;

export function isWebRtcAvailable() {
  return typeof RTCPeerConnection === 'function';
}

export async function deriveWssChatRoomId(offerFpHex, answerFpHex) {
  const a = String(offerFpHex || '').toLowerCase();
  const b = String(answerFpHex || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(a) || !/^[0-9a-f]{64}$/.test(b)) {
    throw new Error('nonce stanza WSS non validi');
  }
  const digest = await sha256(enc.encode(`uc3-wss-chat:${a}:${b}`));
  return toHex(digest).slice(0, 32);
}

function makeMessageEvent(data) {
  if (typeof MessageEvent === 'function') {
    return new MessageEvent('message', { data });
  }
  const ev = new Event('message');
  ev.data = data;
  return ev;
}

export class WssChannel extends EventTarget {
  constructor({
    roomId,
    transport,
    helloIntervalMs = 1500,
    pingIntervalMs = 25000,
    maxMissedPongs = 3,
  }) {
    super();
    if (!roomId || !transport) throw new Error('parametri WssChannel mancanti');
    this.roomId = roomId;
    this.transport = transport;
    this.helloIntervalMs = helloIntervalMs;
    this.pingIntervalMs = pingIntervalMs;
    this.maxMissedPongs = maxMissedPongs;
    this.isWssOnly = true;
    this.readyState = 'connecting';
    this.senderId = toHex(crypto.getRandomValues(new Uint8Array(4)));

    this._seq = 0;
    this.bufferedAmount = 0;
    this._txChain = Promise.resolve();
    this._seen = new Set();
    this._rxQueue = [];
    this._msgListeners = new Set();
    this._drainScheduled = false;
    this._unsub = null;
    this._helloTimer = null;
    this._pingTimer = null;
    this._missedPongs = 0;
    this._connecting = null;
  }

  addEventListener(type, listener, options) {
    super.addEventListener(type, listener, options);
    if (type === 'message' && listener) {
      this._msgListeners.add(listener);
      if (this._rxQueue.length && !this._drainScheduled) {
        this._drainScheduled = true;
        queueMicrotask(() => this._drainRx());
      }
    }
  }

  removeEventListener(type, listener, options) {
    super.removeEventListener(type, listener, options);
    if (type === 'message' && listener) {
      this._msgListeners.delete(listener);
    }
  }

  _drainRx() {
    this._drainScheduled = false;
    if (this.readyState === 'closed' || this._msgListeners.size === 0) return;
    const pending = this._rxQueue.splice(0);
    for (const data of pending) {
      if (this.readyState === 'closed') break;
      this.dispatchEvent(makeMessageEvent(data));
    }
  }

  async connect() {
    if (this._connecting) return this._connecting;
    this._connecting = (async () => {
      try {
        await this.transport.ready();
        if (this.readyState === 'closed') {
          try { this.transport.close(); } catch {}
          return;
        }
        const unsub = await this.transport.subscribe(this.roomId, (raw) => this._onRaw(raw));
        if (this.readyState === 'closed') {
          try { unsub?.(); } catch {}
          try { this.transport.close(); } catch {}
          return;
        }
        this._unsub = unsub;
        const sendHi = () => this._publishFrame({ w: 'hi', s: this.senderId });
        sendHi();
        this._helloTimer = setInterval(() => {
          if (this.readyState !== 'connecting') return;
          sendHi();
        }, this.helloIntervalMs);
        if (typeof this._helloTimer.unref === 'function') this._helloTimer.unref();
      } catch (err) {
        if (this.readyState !== 'closed') {
          this.dispatchEvent(new Event('error'));
          this.close(false);
        }
        throw err;
      }
    })();
    return this._connecting;
  }

  _publishFrame(obj) {
    if (this.readyState === 'closed') return;
    const raw = JSON.stringify(obj);
    this._txChain = this._txChain
      .catch(() => {})
      .then(() => {
        if (this.readyState === 'closed') return;
        return this.transport.publish(this.roomId, raw, { live: true });
      })
      .catch(() => {});
  }

  _markOpen() {
    if (this.readyState !== 'connecting') return;
    if (this._helloTimer) { clearInterval(this._helloTimer); this._helloTimer = null; }
    this.readyState = 'open';
    this._missedPongs = 0;
    this._pingTimer = setInterval(() => {
      if (this.readyState !== 'open') return;
      this._missedPongs += 1;
      if (this._missedPongs > this.maxMissedPongs) {
        this.close(false);
        return;
      }
      this._publishFrame({ w: 'ping', s: this.senderId });
    }, this.pingIntervalMs);
    if (typeof this._pingTimer.unref === 'function') this._pingTimer.unref();
    this.dispatchEvent(new Event('open'));
  }

  _onRaw(raw) {
    if (this.readyState === 'closed') return;
    let msg;
    try { msg = JSON.parse(String(raw)); } catch { return; }
    if (!msg || typeof msg.s !== 'string' || !msg.s || msg.s === this.senderId) return;

    this._missedPongs = 0;
    const w = msg.w;
    if (w === 'hi') {
      this._publishFrame({ w: 'ok', s: this.senderId });
      this._markOpen();
      return;
    }
    if (w === 'ok') {
      this._markOpen();
      return;
    }
    if (w === 'ping') {
      this._publishFrame({ w: 'pong', s: this.senderId });
      return;
    }
    if (w === 'pong') return;
    if (w === 'end') {
      this.close(false);
      return;
    }
    if (w === 'm' && typeof msg.d === 'string' && Number.isInteger(msg.q)) {
      const key = `${msg.s}:${msg.q}`;
      if (this._seen.has(key)) return;
      this._seen.add(key);
      if (this._seen.size > MAX_SEEN) {
        this._seen.delete(this._seen.values().next().value);
      }
      if (this.readyState === 'connecting') this._markOpen();
      if (this._msgListeners.size > 0) {
        this.dispatchEvent(makeMessageEvent(msg.d));
      } else {
        this._rxQueue.push(msg.d);
      }
    }
  }

  send(payload) {
    if (this.readyState !== 'open') throw new Error('canale WSS non aperto');
    const d = String(payload);
    this._publishFrame({ w: 'm', s: this.senderId, q: ++this._seq, d });
    // come RTCDataChannel: chi invia un file rallenta invece di accumulare tutto
    this.bufferedAmount += d.length;
    this._txChain.then(() => { this.bufferedAmount -= d.length; });
  }

  close(notifyPeer = true) {
    if (this.readyState === 'closed') return;
    const wasOpen = this.readyState === 'open';
    this.readyState = 'closed';
    if (this._helloTimer) { clearInterval(this._helloTimer); this._helloTimer = null; }
    if (this._pingTimer) { clearInterval(this._pingTimer); this._pingTimer = null; }
    this._rxQueue.length = 0;

    const cleanupTransport = () => {
      if (this._unsub) { try { this._unsub(); } catch {} this._unsub = null; }
      try { this.transport.close(); } catch {}
    };

    if (notifyPeer && wasOpen) {
      let cleaned = false;
      const done = () => {
        if (cleaned) return;
        cleaned = true;
        cleanupTransport();
      };
      try {
        this._txChain = this._txChain
          .catch(() => {})
          .then(() => this.transport.publish(this.roomId, JSON.stringify({ w: 'end', s: this.senderId }), { live: true }))
          .catch(() => {})
          .finally(done);
        const safety = setTimeout(done, 80);
        if (typeof safety.unref === 'function') safety.unref();
      } catch {
        done();
      }
    } else {
      cleanupTransport();
    }

    this.dispatchEvent(new Event('close'));
  }
}
