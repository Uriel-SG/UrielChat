/**
 * UrielChat — scelta del trasporto di rendezvous.
 *
 * Due strade, stesso contratto (`ready`/`publish`/`subscribe`/`close`):
 *  - **bus pubblico** (default): zero deploy, funziona subito, dipende da
 *    broker MQTT pubblici;
 *  - **relay proprio**: un piccolo Worker che TU deployi, massima affidabilità
 *    e nessuna terza parte (a parte il tuo relay).
 * In entrambi i casi passano SOLO buste cifrate end-to-end.
 */

import { PublicBusTransport } from './public-bus.js';
import { RelayTransport } from './relay-transport.js';
import { NostrTransport } from './nostr-transport.js';
import { NodeWsTransport } from './node-ws-transport.js';

/**
 * Crea il trasporto di rendezvous:
 * - se `relayUrl` è presente: `NodeWsTransport` se `mode === 'node-ws'` o `wss://`,
 *   altrimenti `RelayTransport` HTTP/S (retrocompatibile con `/relay`);
 * - se `mode === 'nostr'`: `NostrTransport` (relay pubblici decentralizzati);
 * - altrimenti: `PublicBusTransport` (MQTT WSS).
 */
export function createRendezvousTransport(relayUrl, { mode = 'auto', nostrRelays } = {}) {
  if (relayUrl) {
    if (mode === 'node-ws' || /^wss:\/\//i.test(relayUrl)) {
      return new NodeWsTransport(relayUrl);
    }
    return new RelayTransport(relayUrl);
  }
  if (mode === 'nostr') return new NostrTransport({ relays: nostrRelays });
  return new PublicBusTransport();
}
