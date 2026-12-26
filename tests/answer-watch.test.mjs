import assert from 'node:assert/strict';
import { AnswerWatch } from '../public/js/net/answer-watch.js';

/** La sveglia di chi risponde a una mia chiamata non va annunciata come chiamata. */

const BOB = 'b'.repeat(64);
const CARL = 'c'.repeat(64);
let clock = 1000000;
const make = () => new AnswerWatch({ now: () => clock });
let n = 0;
const test = async (name, fn) => { await fn(); n++; console.log('  ✓ ' + name); };

await test('nessuna chiamata in corso: è una chiamata vera, subito', async () => {
  const w = make();
  w.ring(BOB);
  assert.equal(w.active, false);
  assert.equal(await w.isAnswer(50), false);
});

await test('push prima dello squillo: aspetta e riconosce il contatto chiamato', async () => {
  const w = make(); w.start(BOB);
  const p = w.isAnswer(1000);
  w.ring(BOB);
  assert.equal(await p, true);
});

await test('squillo prima del push', async () => {
  const w = make(); w.start(BOB); w.ring(BOB);
  clock += 5000;
  assert.equal(await w.isAnswer(50), true);
});

await test('senza squillo (ascolto spento) basta la chat che si apre', async () => {
  const w = make(); w.start(BOB);
  const p = w.isAnswer(1000);
  w.connected(BOB);
  assert.equal(await p, true);
});

await test('push arrivato dopo il collegamento', async () => {
  const w = make(); w.start(BOB); w.connected(BOB);
  clock += 4000;
  assert.equal(await w.isAnswer(50), true);
});

await test('mentre chiamo Bob mi chiama Carl: la notifica resta', async () => {
  const w = make(); w.start(BOB);
  const p = w.isAnswer(1000);
  w.ring(CARL);
  assert.equal(await p, false);
  const w2 = make(); w2.start(BOB); w2.ring(CARL);
  const q = w2.isAnswer(1000);
  w2.ring(BOB);
  assert.equal(await q, false);
});

await test('un solo push per risposta: il secondo è di qualcun altro', async () => {
  const w = make(); w.start(BOB); w.ring(BOB);
  assert.equal(await w.isAnswer(50), true);
  w.connected(BOB);
  assert.equal(await w.isAnswer(50), false);
});

await test('nessuna prova entro il tempo, chiamata finita o prova vecchia: la notifica resta', async () => {
  const w = make(); w.start(BOB);
  assert.equal(await w.isAnswer(30), false);
  const p = w.isAnswer(1000);
  w.stop();
  assert.equal(await p, false);
  w.start(BOB); w.connected(BOB);
  clock += 31000;
  assert.equal(await w.isAnswer(30), false);
  w.start(BOB); w.connected(CARL);
  assert.equal(await w.isAnswer(30), false);
});

console.log(`answer-watch: ${n} test ok`);
