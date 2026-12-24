/**
 * Test di createPeer: "Solo relay TURN" non deve MAI ripiegare su una
 * connessione diretta, che esporrebbe l'IP dell'utente.
 */
import { strict as assert } from 'node:assert';
import { createPeer, hasTurnServer } from '../public/js/net/channel.js';

let cfg = null;
globalThis.RTCPeerConnection = class { constructor(c) { cfg = c; } };
const TURN = [{ urls: ['stun:s.example:3478', 'turns:t.example:443?transport=tcp'], username: 'u', credential: 'c' }];

let passed = 0, failed = 0;
function check(name, fn) {
  cfg = null;
  try { fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

check('solo relay con TURN: policy "relay"', () => {
  createPeer({ useStun: true, iceServers: TURN, relayOnly: true });
  assert.equal(cfg.iceTransportPolicy, 'relay');
});
check('solo relay SENZA TURN: rifiuta e non crea alcuna connessione', () => {
  for (const o of [{ useStun: true }, { useStun: false }, { useStun: true, iceServers: [{ urls: 'stun:s.example' }] }]) {
    assert.throws(() => createPeer({ ...o, relayOnly: true }), /TURN non disponibile/);
  }
  assert.equal(cfg, null);
});
check('senza "solo relay" nulla cambia: STUN predefinito, LAN, TURN', () => {
  createPeer({ useStun: true });
  assert.equal(cfg.iceServers.length, 2);
  assert.equal(cfg.iceTransportPolicy, undefined);
  createPeer(false);
  assert.deepEqual(cfg.iceServers, []);
  createPeer({ useStun: true, iceServers: TURN });
  assert.equal(cfg.iceTransportPolicy, undefined);
});
check('hasTurnServer: riconosce turn/turns, non stun', () => {
  assert.equal(hasTurnServer(TURN), true);
  assert.equal(hasTurnServer([{ urls: 'turn:t.example' }]), true);
  assert.equal(hasTurnServer([{ urls: 'stun:s.example' }]), false);
  assert.equal(hasTurnServer(null), false);
});

console.log(`\n${passed} test passati, ${failed} falliti`);
process.exit(failed ? 1 : 0);
