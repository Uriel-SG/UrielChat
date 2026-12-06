/**
 * Test del relay rendezvous (worker/src/relay.mjs) in Node.
 * Il worker usa solo API standard (Request/Response/crypto) -> eseguibile
 * direttamente senza wrangler.
 */
import { strict as assert } from 'node:assert';

const worker = (await import('../worker/src/relay.mjs')).default;

function makeReq(method, path, body, ip = '1.2.3.4') {
  return new Request('https://relay.test' + path, {
    method,
    body: body ? JSON.stringify(body) : undefined,
    headers: { 'content-type': 'application/json', 'cf-connecting-ip': ip },
  });
}

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

await check('crea stanza con id valido', async () => {
  const res = await worker.fetch(makeReq('POST', '/room'));
  assert.equal(res.status, 200);
  const { id } = await res.json();
  assert.match(id, /^[a-f0-9]{32}$/);
});

await check('push + poll ritorna il blob', async () => {
  const { id } = await (await worker.fetch(makeReq('POST', '/room'))).json();
  const push = await worker.fetch(makeReq('POST', `/room/${id}/push`, { blob: 'ciao' }));
  assert.equal(push.status, 200);
  const poll = await worker.fetch(makeReq('GET', `/room/${id}/poll?after=-1`));
  assert.equal(poll.status, 200);
  const data = await poll.json();
  assert.equal(data.blob, 'ciao');
  assert.equal(data.index, 0);
});

await check('poll senza nuovi blob -> 204', async () => {
  const { id } = await (await worker.fetch(makeReq('POST', '/room'))).json();
  const poll = await worker.fetch(makeReq('GET', `/room/${id}/poll?after=-1`));
  assert.equal(poll.status, 204);
});

await check('poll con after avanza correttamente', async () => {
  const { id } = await (await worker.fetch(makeReq('POST', '/room'))).json();
  await worker.fetch(makeReq('POST', `/room/${id}/push`, { blob: 'a' }));
  await worker.fetch(makeReq('POST', `/room/${id}/push`, { blob: 'b' }));
  const p1 = await worker.fetch(makeReq('GET', `/room/${id}/poll?after=-1`));
  assert.equal((await p1.json()).blob, 'a');
  const p2 = await worker.fetch(makeReq('GET', `/room/${id}/poll?after=0`));
  assert.equal((await p2.json()).blob, 'b');
});

await check('rifiuta stanza inesistente', async () => {
  const res = await worker.fetch(makeReq('GET', `/room/${'0'.repeat(32)}/poll`));
  assert.equal(res.status, 404);
});

await check('rifiuta blob oversize (DoS)', async () => {
  const { id } = await (await worker.fetch(makeReq('POST', '/room'))).json();
  const res = await worker.fetch(makeReq('POST', `/room/${id}/push`, { blob: 'x'.repeat(70 * 1024) }));
  assert.ok(res.status === 400 || res.status === 413);
});

await check('rifiuta id malformato (path traversal)', async () => {
  const res = await worker.fetch(makeReq('GET', '/room/../../etc/passwd/poll'));
  assert.equal(res.status, 404);
});

await check('rate limit per IP', async () => {
  const ip = 'rate-test-ip';
  let last;
  // richieste che non creano stanze: il tetto globale delle stanze non c'entra
  for (let i = 0; i < 610; i++) {
    last = await worker.fetch(makeReq('GET', `/room/${'0'.repeat(32)}/poll?after=-1`, undefined, ip));
  }
  assert.equal(last.status, 429);
});

await check('stanza deterministica: POST /room/:id crea e ritorna lo stesso id', async () => {
  const id = 'a'.repeat(32);
  const res = await worker.fetch(makeReq('POST', `/room/${id}`, undefined, 'det-ip-1'));
  assert.equal(res.status, 200);
  assert.equal((await res.json()).id, id);
});

await check('stanza deterministica: idempotente e riusabile (push/poll)', async () => {
  const id = 'b'.repeat(32);
  await worker.fetch(makeReq('POST', `/room/${id}`, undefined, 'det-ip-2'));
  const again = await worker.fetch(makeReq('POST', `/room/${id}`, undefined, 'det-ip-2'));
  assert.equal(again.status, 200);
  const push = await worker.fetch(makeReq('POST', `/room/${id}/push`, { blob: 'H.invito' }, 'det-ip-2'));
  assert.equal(push.status, 200);
  const poll = await worker.fetch(makeReq('GET', `/room/${id}/poll?after=-1`));
  assert.equal((await poll.json()).blob, 'H.invito');
});

await check('stanza deterministica: rifiuta id non esadecimale a 32 cifre', async () => {
  const res = await worker.fetch(makeReq('POST', '/room/../../pwn', undefined, 'det-ip-3'));
  assert.ok(res.status === 404 || res.status === 400, 'atteso 400/404, ottenuto ' + res.status);
  const res2 = await worker.fetch(makeReq('POST', `/room/${'z'.repeat(32)}`, undefined, 'det-ip-3'));
  assert.equal(res2.status, 404);
});

await check('GET su /room/:id non è ammesso (solo POST)', async () => {
  const res = await worker.fetch(makeReq('GET', `/room/${'c'.repeat(32)}`));
  assert.equal(res.status, 404);
});

await check('CORS preflight', async () => {
  const res = await worker.fetch(new Request('https://relay.test/room', { method: 'OPTIONS' }));
  assert.equal(res.status, 204);
  assert.ok(res.headers.get('access-control-allow-origin'));
});

await check('stanza riusata: la finestra dei blob evita la saturazione (niente 409)', async () => {
  // BUG REALE corretto: le stanze dei contatti salvati vengono riusate ad ogni
  // richiamo. Prima si riempivano (max 8) e il push veniva RIFIUTATO: le
  // chiamate smettevano di funzionare finché la stanza non scadeva (l'utente
  // doveva "ricaricare l'app"). Ora si tiene una finestra degli ultimi blob.
  const id = 'd'.repeat(32);
  await worker.fetch(makeReq('POST', `/room/${id}`, undefined, 'win-ip'));

  let last;
  for (let i = 0; i < 12; i++) {
    last = await worker.fetch(makeReq('POST', `/room/${id}/push`, { blob: 'b' + i }, 'win-ip'));
    assert.equal(last.status, 200, 'push #' + i + ' non deve essere rifiutato');
  }

  // il polling continua a funzionare e gli indici assoluti avanzano col base
  const primo = await (await worker.fetch(makeReq('GET', `/room/${id}/poll?after=-1`))).json();
  assert.ok(Number.isInteger(primo.index) && primo.index >= 1,
    'indice assoluto atteso >= 1, ricevuto ' + primo.index);
  assert.match(String(primo.blob), /^b\d+$/, 'deve arrivare un blob ancora disponibile');

  // il client che è rimasto indietro riceve il più vecchio disponibile (niente buchi)
  const indietro = await (await worker.fetch(makeReq('GET', `/room/${id}/poll?after=0`))).json();
  assert.ok(indietro.index >= primo.index, 'gli indici non devono regredire');

  // in pari con l'ultimo blob: 204, nessun errore
  const pari = await worker.fetch(makeReq('GET', `/room/${id}/poll?after=11`));
  assert.equal(pari.status, 204);
  // cursore OLTRE la fine (stanza ricreata): il client viene avvisato di ripartire
  const oltre = await worker.fetch(makeReq('GET', `/room/${id}/poll?after=9999`));
  assert.equal(oltre.status, 200);
  assert.deepEqual(await oltre.json(), { reset: true });
});

await check('clear: svuota i blob ma la numerazione NON riparte (chi ascolta non perde nulla)', async () => {
  const id = 'e'.repeat(32);
  await worker.fetch(makeReq('POST', `/room/${id}`, undefined, 'clr-ip'));
  await worker.fetch(makeReq('POST', `/room/${id}/push`, { blob: 'x' }, 'clr-ip'));
  await worker.fetch(makeReq('POST', `/room/${id}/clear`, undefined, 'clr-ip'));
  const res = await worker.fetch(makeReq('GET', `/room/${id}/poll?after=-1`, undefined, 'clr-ip'));
  assert.equal(res.status, 204, 'dopo il clear non ci sono blob');
  // chi aveva già letto l'indice 0 riceve il blob successivo come indice 1
  await worker.fetch(makeReq('POST', `/room/${id}/push`, { blob: 'y' }, 'clr-ip'));
  const next = await (await worker.fetch(makeReq('GET', `/room/${id}/poll?after=0`, undefined, 'clr-ip'))).json();
  assert.equal(next.blob, 'y');
  assert.equal(next.index, 1);
});

await check('stanza ricreata dopo la scadenza: l ascoltatore riceve "reset" e non perde le chiamate', async () => {
  const id = 'f'.repeat(32);
  await worker.fetch(makeReq('POST', `/room/${id}`, undefined, 'rst-ip'));
  await worker.fetch(makeReq('POST', `/room/${id}/push`, { blob: 'nuovo' }, 'rst-ip'));
  // un ascoltatore che aveva letto fino all'indice 5 di una stanza ormai scaduta
  const res = await worker.fetch(makeReq('GET', `/room/${id}/poll?after=5`, undefined, 'rst-ip'));
  assert.deepEqual(await res.json(), { reset: true });
  // ripartendo da -1 riceve il blob nuovo
  const again = await (await worker.fetch(makeReq('GET', `/room/${id}/poll?after=-1`, undefined, 'rst-ip'))).json();
  assert.equal(again.blob, 'nuovo');
});

await check('blob oltre 16 KB rifiutato', async () => {
  const id = 'c'.repeat(32);
  await worker.fetch(makeReq('POST', `/room/${id}`, undefined, 'big-ip'));
  const res = await worker.fetch(makeReq('POST', `/room/${id}/push`, { blob: 'x'.repeat(17 * 1024) }, 'big-ip'));
  assert.ok(res.status === 400 || res.status === 413, 'status ' + res.status);
});

console.log(`\n${passed} test passati, ${failed} falliti`);
process.exit(failed ? 1 : 0);
