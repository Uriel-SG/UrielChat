import { test, expect } from './fixtures.mjs';

/**
 * E2E (nel browser, serve WebRTC): protocollo di richiamo dei contatti salvati
 * con un trasporto finto in memoria.
 *
 * 1) La busta ECIES non autentica il mittente: chiunque conosca la mia chiave
 *    pubblica può sigillarne una. Un invito firmato da un ESTRANEO non deve
 *    vincere la corsa (prima si applicava il suo SDP, rivelandogli il nostro IP).
 * 2) Annullare DOPO aver ricevuto il codice deve chiudere subito il flusso
 *    (prima restava appeso fino a 20 minuti con i timer attivi).
 */
test('richiamo: codice di un estraneo ignorato, annullamento immediato', async ({ page }) => {
  const esito = await page.evaluate(async () => {
    const { reachContact } = await import('/js/net/rendezvous-flow.js');
    const { hostConnection } = await import('/js/net/connect.js');
    const { sealEnvelope } = await import('/js/net/envelope.js');
    const { deriveSecretCallRooms, isHostRole } = await import('/js/net/rendezvous.js');
    const { toHex, sha256, concat } = await import('/js/crypto/util.js');

    // identità in memoria (niente IndexedDB: non tocca quella dell'app)
    async function ident(alias) {
      const s = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
      const e = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
      const ecdsaPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', s.publicKey));
      const ecdhPubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', e.publicKey));
      return {
        alias, ecdsaPubRaw, ecdhPubRaw, ecdsaPriv: s.privateKey, ecdhPriv: e.privateKey,
        fingerprint: toHex(await sha256(concat(ecdsaPubRaw, ecdhPubRaw))),
      };
    }
    const alice = await ident('Alice');
    let bob = await ident('Bob');
    // Bob deve fare da JOINER (impronta maggiore): è il lato che attende l'invito
    while (isHostRole(bob.fingerprint, alice.fingerprint)) bob = await ident('Bob');
    const mallory = await ident('Mallory');

    // trasporto finto: pub/sub in memoria
    const subs = new Map();
    const transport = {
      republishMs: 0,
      async publish(room, payload) {
        for (const cb of subs.get(room) || []) setTimeout(() => cb(payload), 0);
      },
      async subscribe(room, cb) {
        if (!subs.has(room)) subs.set(room, new Set());
        subs.get(room).add(cb);
        return () => subs.get(room).delete(cb);
      },
    };

    let pcs = 0;
    let abort = false;
    const flow = reachContact({
      transport, identity: bob,
      contact: { alias: 'Alice', fingerprint: alice.fingerprint, ecdhPub: toHex(alice.ecdhPubRaw) },
      onPc: () => { pcs++; },
      shouldAbort: () => abort,
      timeoutMs: 60000,
    }).then(() => 'aperto', (e) => 'errore: ' + e.message);

    const rooms = await deriveSecretCallRooms(alice, { fingerprint: bob.fingerprint, ecdhPub: toHex(bob.ecdhPubRaw) });
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

    // 1) Mallory sigilla per Bob un invito VALIDO ma firmato da sé
    const fake = await hostConnection(mallory);
    await transport.publish(rooms.offer, await sealEnvelope(toHex(bob.ecdhPubRaw), rooms.offer, fake.invite, mallory));
    await sleep(2000);
    const pcsDopoEstraneo = pcs;

    // 2) arriva l'invito vero di Alice: Bob lo accetta (crea la sua PeerConnection)
    const real = await hostConnection(alice);
    await transport.publish(rooms.offer, await sealEnvelope(toHex(bob.ecdhPubRaw), rooms.offer, real.invite, alice));
    for (let i = 0; i < 50 && pcs === 0; i++) await sleep(100);
    const pcsDopoAlice = pcs;

    // 3) annullamento con il codice già ricevuto: deve chiudersi in pochi secondi
    const t0 = Date.now();
    abort = true;
    const fine = await Promise.race([flow, sleep(8000).then(() => 'appeso')]);
    fake.cancel(); real.cancel();
    return { pcsDopoEstraneo, pcsDopoAlice, fine, ms: Date.now() - t0 };
  });

  expect(esito.pcsDopoEstraneo, 'il codice di un estraneo non deve creare una PeerConnection').toBe(0);
  expect(esito.pcsDopoAlice, 'il codice del contatto atteso viene accettato').toBe(1);
  expect(esito.fine).toBe('errore: annullato');
  expect(esito.ms).toBeLessThan(5000);
});
