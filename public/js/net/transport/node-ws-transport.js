/**
 * UrielChat — trasporto WebSocket per `urielchat-node` (Durable Objects).
 * Zero polling, consegna istantanea via WebSocket Hibernation (`wss://.../ws/:roomId`).
 */
export class NodeWsTransport {
  constructor(baseUrl, { wsFactory = (u) => new WebSocket(u) } = {}) {
    if (typeof baseUrl !== 'string' || !/^(https|wss):\/\/./i.test(baseUrl)) {
      throw new Error('URL nodo non valido (serve https:// o wss://)');
    }
    this.baseHttp = baseUrl.replace(/^wss:/i, 'https:').replace(/\/+$/, '');
    this.baseWs = baseUrl.replace(/^https:/i, 'wss:').replace(/\/+$/, '');
    this.wsFactory = wsFactory;
    this.conns = new Map(); // roomId -> { ws, cbs: Set, closed }
    this.republishMs = 0;
    this.closed = false;
    this.lastOk = 0;
  }

  isHealthy() {
    if (this.closed) return false;
    for (const c of this.conns.values()) if (c.ws?.readyState === 1) return true;
    return (Date.now() - this.lastOk) < 30000;
  }

  async ready() {
    if (this.closed) throw new Error('trasporto chiuso');
    const res = await fetch(this.baseHttp + '/health');
    if (!res.ok) throw new Error('nodo non raggiungibile (' + res.status + ')');
    this.lastOk = Date.now();
    return 1;
  }

  _ensureWs(roomId) {
    if (this.conns.has(roomId)) return Promise.resolve(this.conns.get(roomId));
    const rec = { ws: null, cbs: new Set(), closed: false };
    this.conns.set(roomId, rec);
    return new Promise((resolve, reject) => {
      const ws = this.wsFactory(this.baseWs + '/ws/' + encodeURIComponent(roomId));
      rec.ws = ws;
      let settled = false;
      ws.onopen = () => {
        this.lastOk = Date.now();
        if (!settled) { settled = true; resolve(rec); }
      };
      ws.onmessage = (ev) => {
        this.lastOk = Date.now();
        let data;
        try { data = JSON.parse(String(ev.data)); } catch { return; }
        if (typeof data?.blob === 'string') {
          for (const fn of rec.cbs) { try { fn(data.blob); } catch {} }
        }
      };
      ws.onclose = () => {
        if (!settled) { settled = true; reject(new Error('ws chiuso')); }
        if (!rec.closed && !this.closed) {
          this.conns.delete(roomId);
          setTimeout(() => {
            if (!this.closed && rec.cbs.size) {
              this._ensureWs(roomId).then((r) => { for (const f of rec.cbs) r.cbs.add(f); }).catch(() => {});
            }
          }, 1500);
        }
      };
      ws.onerror = () => {};
    });
  }

  async publish(roomId, payload, opts = {}) {
    if (this.closed) throw new Error('trasporto chiuso');
    const body = opts?.live ? { blob: String(payload), live: true } : { blob: String(payload) };
    const wire = JSON.stringify(body);
    const rec = this.conns.get(roomId);
    if (rec?.ws?.readyState === 1) {
      rec.ws.send(wire);
      return;
    }
    const res = await fetch(this.baseHttp + '/room/' + encodeURIComponent(roomId) + '/push', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: wire,
    });
    if (!res.ok) throw new Error('push nodo fallito (' + res.status + ')');
  }

  async subscribe(roomId, cb) {
    const rec = await this._ensureWs(roomId);
    rec.cbs.add(cb);
    return () => {
      rec.cbs.delete(cb);
      if (!rec.cbs.size) {
        rec.closed = true;
        try { rec.ws?.close(); } catch {}
        this.conns.delete(roomId);
      }
    };
  }

  close() {
    this.closed = true;
    for (const rec of this.conns.values()) {
      rec.closed = true;
      try { rec.ws?.close(); } catch {}
    }
    this.conns.clear();
  }
}
