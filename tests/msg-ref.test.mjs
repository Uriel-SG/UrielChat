import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeRef, refToWire, refFromWire, fileKind, scrubRefs, editEntries, REF_MAX_CHARS } from '../public/js/net/msg-ref.js';

const ID = 'a'.repeat(16);
const ID2 = 'b'.repeat(16);

test('citazione: andata e ritorno, con "mio" e "tuo" scambiati', () => {
  const ref = makeRef({ id: ID, out: true, kind: 'm', text: ' ciao\n  mondo ' });
  assert.deepEqual(ref, { id: ID, out: true, t: 'm', s: 'ciao mondo' });
  assert.deepEqual(refFromWire(JSON.parse(JSON.stringify(refToWire(ref)))), { ...ref, out: false });
  assert.equal(refToWire(null), undefined);
});

test('citazione: il testo si taglia senza spezzare le emoji', () => {
  const s = makeRef({ id: ID, out: false, kind: 'm', text: '😀'.repeat(500) }).s;
  assert.equal([...s].length, REF_MAX_CHARS);
  assert.ok(s.endsWith('😀…'));
});

test('citazione: i messaggi a tempo e i media non portano contenuto', () => {
  assert.deepEqual(makeRef({ id: ID, out: true, kind: 'm', text: 'segreto', ttl: 30 }), { id: ID, out: true, t: 'e', s: '' });
  assert.equal(makeRef({ id: ID, out: true, kind: 'i', text: 'foto.png' }).s, '');
  assert.equal(makeRef({ id: ID, out: true, kind: 'l', text: '41.9, 12.5' }).s, '');
  assert.equal(makeRef({ id: ID, out: true, kind: 'f', text: 'doc.pdf' }).s, 'doc.pdf');
  assert.equal(makeRef({ id: 'x', out: true, kind: 'm' }), null);
});

test('citazione: dal contatto si accetta solo ciò che è valido', () => {
  for (const bad of [null, 'x', [], {}, { id: 1, t: 'm' }, { id: ID, t: '__proto__' }, { id: 'zz', t: 'm' }, { id: ID }]) {
    assert.equal(refFromWire(bad), null);
  }
  assert.equal(refFromWire({ id: ID.toUpperCase(), t: 'm', s: 'x'.repeat(9000) }).s.length, REF_MAX_CHARS);
  assert.equal(refFromWire({ id: ID, t: 'm', s: { a: 1 } }).s, '');
  assert.equal(refFromWire({ id: ID, t: 'e', s: 'segreto' }).s, '');
});

test('tipo di file', () => {
  assert.deepEqual(['image/png', 'audio/webm', 'application/pdf', undefined].map(fileKind), ['i', 'a', 'f', 'f']);
});

test('eliminare un messaggio cancella il testo anche dalle citazioni', () => {
  const out = scrubRefs([{ id: ID2, text: 'ok', re: { id: ID, out: true, t: 'm', s: 'segreto' } }, { id: 'c' }], ID);
  assert.ok(!JSON.stringify(out).includes('segreto'));
  assert.equal(out[0].re.t, 'x');
});

test('modifica: solo il messaggio giusto, solo di chi lo ha scritto', () => {
  const list = [
    { id: ID, t: 'm', out: true, text: 'uno' },
    { id: ID2, t: 'm', out: false, text: 'due', re: { id: ID, out: true, t: 'm', s: 'uno' } },
  ];
  const next = editEntries(list, ID, 'UNO', true);
  assert.equal(next[0].text, 'UNO');
  assert.equal(next[0].ed, true);
  assert.equal(next[1].text, 'due');
  assert.equal(next[1].re.s, 'UNO');
  assert.equal(editEntries(list, ID, 'falso', false), null);   // il contatto non riscrive i miei
  assert.equal(editEntries([{ id: ID, t: 'f', out: true }], ID, 'x', true), null);
  assert.equal(list[0].text, 'uno');
});
