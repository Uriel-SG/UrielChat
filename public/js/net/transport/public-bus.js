/**
 * UrielChat — trasporto rendezvous su broker MQTT pubblici (WSS).
 *
 * PERCHÉ: due contatti salvati devono ritrovarsi senza scambiarsi il QR e
 * senza che nessuno debba deployare un server. I broker MQTT pubblici offrono
 * pub/sub gratuito e già esistente: l'app si limita a usarlo.
 *
 * SICUREZZA: il bus è un postino MUTO e NON fidato. Vedrà solo ciphertext
 * (buste di net/envelope.js) su un topic opaco derivato dalle impronte.
 * Chiunque può iscriversi al topic: per questo non ci passa MAI testo in
 * chiaro, e nessuna decisione di fiducia dipende dal bus.
 *
 * FAN-OUT: ci si connette a TUTTI i broker raggiungibili e si pubblica su
 * tutti, così due peer si incontrano se hanno anche un solo broker in comune
 * e raggiungibile.
 *
 * RICONNESSIONE: i broker pubblici chiudono le connessioni inattive o sotto
 * carico. Senza riconnessione l'ascolto dei contatti moriva in silenzio
 * (sintomo: "le chiamate arrivano solo ricaricando l'app"). Qui ogni broker
 * perso viene riconnesso con un tentativo ritardato e tutte le sottoscrizioni
 * desiderate vengono ripristinate.
 */

import { MqttWsClient } from './mqtt-ws.js';

export const TOPIC_PREFIX = 'p/';

/**
 * Broker pubblici noti (nessun account). L'ordine è solo una preferenza.
 * Se cambiano/disponibilità varia, basta aggiornare questa lista.
 */
export const DEFAULT_BROKERS = [
  'wss://broker.emqx.io:8084/mqtt',
  'wss://broker.hivemq.com:8884/mqtt',
  'wss://test.mosquitto.org:8081/',
];

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/** Topic opaco per la stanza: nessun alias/impronta in chiaro. */
export function topicFor(roomId) {
  if (!/^[a-f0-9]{32}$/.test(String(roomId))) throw new Error('id stanza non valido');
  return TOPIC_PREFIX + roomId;
}

export class PublicBusTransport {
  constructor({
    // keepalive 60 s: in background Chrome esegue i timer al massimo una volta
    // al minuto; con 30 s la finestra di vitalità (50 s) scadeva ad ogni tick
    // e l'ascolto si chiudeva e riapriva di continuo
    brokers = DEFAULT_BROKERS, wsFactory, keepAliveSec = 60, connectTimeoutMs = 8000,
    reconnectDelayMs = 1500, maxReconnectDelayMs = 60000, livenessGraceMs = 5000, minPingMs = 5000,
  } = {}) {
    this.brokers = [...brokers];
    this.wsFactory = wsFactory;
    this.keepAliveSec = keepAliveSec;
    this.connectTimeoutMs = connectTimeoutMs;
    this.reconnectDelayMs = reconnectDelayMs;
    this.maxReconnectDelayMs = maxReconnectDelayMs;
    this.livenessGraceMs = livenessGraceMs;
    this.minPingMs = minPingMs;

    this.clients = [];              // { url, client } connessi
    this.desired = new Map();       // topic -> Set<cb> (da ripristinare)
    this.connecting = null;
    this.waiters = new Set();       // chi aspetta il primo broker pronto
    this.reconnecting = new Set();  // url con un tentativo in corso
    this.closed = false;
    // Su un bus pub/sub un messaggio pubblicato prima che l'altro sia
    // iscritto va perso (QoS 0): il flow deve ripubblicare la busta.
    this.republishMs = 2500;
  }

  /** Broker attualmente connessi (diagnostica/watchdog). */
  aliveClients() {
    // Non basta `connected`: un socket half-open resta "connected" per sempre
    // (il browser non emette `onclose`), quindi si userebbe un canale morto.
    return this.clients.filter(({ client }) => (
      typeof client.isAlive === 'function' ? client.isAlive() : client.connected
    )).length;
  }

  /** Contratto comune con il relay: il canale ha dato segni di vita. */
  isHealthy() {
    return !this.closed && this.aliveClients() > 0;
  }

  /**
   * Connette a tutti i broker, ma è pronto appena risponde il PRIMO: aspettarli
   * tutti significava pagare il timeout intero (8 s) a ogni chiamata quando uno
   * solo è giù. Gli altri si aggiungono da soli appena pronti, con le loro
   * sottoscrizioni, e ricevono le buste alla ripubblicazione successiva.
   */
  async ready() {
    if (this.closed) throw new Error('trasporto chiuso');
    this._pruneDead();     // i socket morti vanno tolti e riconnessi
    if (this.aliveClients() === 0) {
      if (!this.connecting) {
        this.connecting = this._connectAll().finally(() => { this.connecting = null; });
      }
      let wake;
      const first = new Promise((resolve) => { wake = resolve; });
      this.waiters.add(wake);
      try { await Promise.race([first, this.connecting]); } catch { /* valutato sotto */ }
      this.waiters.delete(wake);
      if (this.closed) throw new Error('trasporto chiuso');
    }
    if (this.aliveClients() === 0) throw new Error('nessun broker pubblico raggiungibile');
    return this.aliveClients();
  }

  /**
   * Toglie i client che non danno più segni di vita e ne pianifica la
   * riconnessione (che ripristina anche le sottoscrizioni).
   */
  _pruneDead() {
    for (const { url, client } of [...this.clients]) {
      if (typeof client.isAlive === 'function' && client.isAlive()) continue;
      this._onLost(url, client);
      try { client.close(); } catch { /* già chiuso */ }
    }
  }

  async _newClient(url) {
    const client = new MqttWsClient(url, {
      wsFactory: this.wsFactory,
      keepAliveSec: this.keepAliveSec,
      connectTimeoutMs: this.connectTimeoutMs,
      livenessGraceMs: this.livenessGraceMs,
      minPingMs: this.minPingMs,
    });
    client.onClose = () => this._onLost(url, client);
    return client;
  }

  /** C'è già un client vivo per questo broker? (niente connessioni doppie) */
  _hasAlive(url) {
    return this.clients.some(({ url: u, client: c }) => u === url
      && (typeof c.isAlive === 'function' ? c.isAlive() : c.connected));
  }

  /** Aggiunge un client connesso, a meno che il broker non ne abbia già uno vivo. */
  _adopt(url, client) {
    if (this.closed || this._hasAlive(url)) {
      client.onClose = null;
      try { client.close(); } catch { /* già chiuso */ }
      return false;
    }
    this.clients.push({ url, client });
    for (const wake of this.waiters) wake();
    return true;
  }

  async _connectAll() {
    // i broker con una riconnessione già in corso li lascio a quella: altrimenti
    // si aprirebbero due socket per lo stesso broker (messaggi consegnati due volte)
    const tentativi = this.brokers.filter((url) => !this.reconnecting.has(url)).map(async (url) => {
      const client = await this._newClient(url);
      try {
        await client.connect();
      } catch {
        try { client.close(); } catch { /* già chiuso */ }
        return;
      }
      if (this._adopt(url, client)) await this._resubscribeOne(client);
    });
    await Promise.all(tentativi);
    return this.aliveClients();
  }

  /** Ripristina le sottoscrizioni desiderate su tutti i client connessi. */
  async _resubscribeAll() {
    for (const { client } of this.clients) await this._resubscribeOne(client);
  }

  async _resubscribeOne(client) {
    if (!client.connected) return;
    for (const [topic, set] of this.desired) {
      if (!set.size) continue;
      for (const cb of set) {
        try { await client.subscribe(topic, cb); } catch { /* broker giù */ }
      }
    }
  }

  /** Un broker è caduto: lo si toglie e si pianifica la riconnessione. */
  _onLost(url, client) {
    this.clients = this.clients.filter((c) => c.client !== client);
    this._scheduleReconnect(url);
  }

  _scheduleReconnect(url) {
    if (this.closed || this.reconnecting.has(url)) return;
    this.reconnecting.add(url);
    let delay = this.reconnectDelayMs;
    const attempt = async () => {
      if (this.closed) { this.reconnecting.delete(url); return; }
      // se nel frattempo esiste già un client vivo per questo broker (es. la
      // potatura ha fatto scattare una riconnessione completa), non duplicarlo
      if (this._hasAlive(url)) { this.reconnecting.delete(url); return; }
      const client = await this._newClient(url);
      let ok = false;
      try {
        await client.connect();
        ok = true;
      } catch {
        try { client.close(); } catch { /* già chiuso */ }
      }
      if (!ok && !this.closed) {
        // riprova più tardi, con attesa crescente: un broker giù (o che ci
        // chiude di continuo) non deve generare una tempesta di riconnessioni
        delay = Math.min(delay * 2, this.maxReconnectDelayMs);
        setTimeout(attempt, delay);
        return;
      }
      this.reconnecting.delete(url);
      if (!ok) return;
      // chiuso nel frattempo o già rimpiazzato: il nuovo client va chiuso,
      // altrimenti resterebbe connesso per sempre fuori dal nostro controllo
      if (this._adopt(url, client)) await this._resubscribeOne(client);   // torna a ricevere gli squilli
    };
    setTimeout(attempt, delay);
  }

  /** Pubblica la busta su tutti i broker disponibili. */
  async publish(roomId, payload) {
    await this.ready();
    const topic = topicFor(roomId);
    const bytes = typeof payload === 'string' ? textEncoder.encode(payload) : payload;
    let sent = 0;
    for (const { client } of this.clients) {
      try { client.publish(topic, bytes); sent++; } catch { /* broker caduto: gli altri restano */ }
    }
    if (!sent) throw new Error('nessun broker disponibile per l\'invio');
  }

  /** Iscrive `cb` alla busta in arrivo su questa stanza. Ritorna l'off. */
  async subscribe(roomId, cb) {
    const topic = topicFor(roomId);
    // la decodifica sta QUI: così vale anche per le ri-iscrizioni automatiche
    const handler = (bytes) => {
      try { cb(textDecoder.decode(bytes)); } catch { /* handler ostile */ }
    };
    if (!this.desired.has(topic)) this.desired.set(topic, new Set());
    this.desired.get(topic).add(handler);

    const forget = () => {
      const set = this.desired.get(topic);
      if (set) { set.delete(handler); if (!set.size) this.desired.delete(topic); }
    };
    try {
      await this.ready();
    } catch (err) {
      forget();
      throw err;
    }
    try {
      // basta la prima conferma: un broker lento non deve trattenere la chiamata
      await Promise.any(this.clients.map(({ client }) => client.subscribe(topic, handler)));
    } catch {
      forget();
      throw new Error('iscrizione fallita su tutti i broker');
    }
    return () => {
      const set = this.desired.get(topic);
      if (set) { set.delete(handler); if (!set.size) this.desired.delete(topic); }
      for (const { client } of this.clients) {
        try { client.unsubscribe?.(topic, handler); } catch { /* già rimosso */ }
      }
    };
  }

  close() {
    this.closed = true;
    for (const wake of this.waiters) wake();
    for (const { client } of this.clients) {
      client.onClose = null;   // niente riconnessione dopo la chiusura voluta
      try { client.close(); } catch { /* già chiuso */ }
    }
    this.clients = [];
    this.desired.clear();
  }
}
