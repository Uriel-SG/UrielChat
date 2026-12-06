/**
 * UrielChat — adattatore del relay HTTP al contratto `RendezvousTransport`.
 *
 * Serve a usare un relay PROPRIO (Cloudflare Worker, vedi worker/src/relay.mjs)
 * con lo stesso flusso del bus pubblico. Il relay è opaco: trasporta solo le
 * buste cifrate (net/envelope.js) e non vede mai i messaggi della chat.
 *
 * Differenze rispetto al bus: il relay conserva i blob per 10 minuti, quindi
 * `subscribe` è un POLLING con indice (`after`) che non riconsegna due volte.
 */

import { RendezvousClient } from '../rendezvous.js';

const POLL_INTERVAL = 1200;   // ms (rientra nel rate limit del worker)

export class RelayTransport {
  constructor(baseUrl) {
    this.client = new RendezvousClient(baseUrl);
    this.offs = new Set();
    // Il relay CONSERVA i blob (TTL 10 min): nessuna ripubblicazione necessaria.
    this.republishMs = 0;
    this.lastOk = 0;   // ultimo polling riuscito (diagnostica/watchdog)
  }

  /** true se il canale ha dato segni di vita di recente */
  isHealthy() {
    return !this.client.closed && (Date.now() - this.lastOk) < 20000;
  }

  /** Verifica che il relay sia raggiungibile (crea e scarta una stanza). */
  async ready() {
    await this.client.createRoom();
    return 1;
  }

  async publish(roomId, payload) {
    await this.client.ensureRoom(roomId);
    await this.client.push(roomId, payload);
  }

  /** Polling della stanza. Ritorna la funzione di stop. */
  async subscribe(roomId, cb) {
    await this.client.ensureRoom(roomId);
    let stop = false;
    let last = -1;
    let failures = 0;
    (async () => {
      while (!stop && !this.client.closed) {
        try {
          const data = await this.client.pollAfter(roomId, last);
          failures = 0;
          this.lastOk = Date.now();
          // stanza scaduta e ricreata: la numerazione è ripartita da 0
          if (data?.reset) { last = -1; continue; }
          if (data) { last = data.index; cb(data.blob); continue; }
        } catch {
          failures++;
          // la stanza può essere scaduta o cancellata (TTL): la riassicuro,
          // altrimenti l'ascolto resterebbe muto per sempre
          if (failures >= 3) {
            failures = 0;
            try { await this.client.ensureRoom(roomId); } catch { /* rete giù */ }
          }
        }
        // con molte stanze in ascolto (un contatto salvato = una stanza) si
        // rallenta, così un solo dispositivo non esaurisce il rate limit del relay
        await new Promise((r) => setTimeout(r, POLL_INTERVAL * Math.max(1, this.offs.size / 3)));
      }
    })();
    const off = () => { stop = true; this.offs.delete(off); };
    this.offs.add(off);
    return off;
  }

  close() {
    for (const off of [...this.offs]) { try { off(); } catch { /* già fermo */ } }
    this.offs.clear();
    this.client.close();
  }
}