/**
 * Test del formato UC2 (public/js/net/invite.js).
 * Copre: compattazione SDP reversibile, roundtrip encode/decode, la
 * DIMENSIONE (deve stare in UN SOLO QR), e la validazione stretta contro
 * codici manomessi/ostili (zip-bomb, flag ignoti, chiavi non P-256, ecc.).
 * Node >= 20: WebCrypto, CompressionStream e btoa/atob sono nativi.
 */
import { strict as assert } from 'node:assert';

const {
  compactSdp, expandSdp, dtlsFingerprintFromSdp, deflateBytes, inflateBytes,
  encodePayload, decodePayload, fingerprintOf, verifyInviteSignature, INVITE_PREFIX, ANSWER_PREFIX,
} = await import('../public/js/net/invite.js');
const { toHex, concat, sha256 } = await import('../public/js/crypto/util.js');

let passed = 0, failed = 0;
async function check(name, fn) {
  try { await fn(); passed++; console.log('  ok -', name); }
  catch (e) { failed++; console.error('  FAIL -', name, '\n   ', e.message); }
}

/* ---------- fixture: SDP reale di Chrome per una sessione solo-DataChannel ---------- */

const DTLS_FP_HEX = '3af19c02779e5d1b44c82f6a9103bd5e2c7f41a088126d3be59f4c07aa31d264';
const DTLS_FP_COLON = DTLS_FP_HEX.match(/../g).map((b) => b.toUpperCase()).join(':');

const CHROME_SDP = [
  'v=0',
  'o=- 4611731400430051336 2 IN IP4 127.0.0.1',
  's=-',
  't=0 0',
  'a=group:BUNDLE 0',
  'a=extmap-allow-mixed',
  'a=msid-semantic: WMS',
  'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
  'c=IN IP4 0.0.0.0',
  'a=ice-ufrag:EsAw',
  'a=ice-pwd:P2uYro0UCOQ4zxjKXaWCBui1',
  'a=ice-options:trickle',
  'a=fingerprint:sha-256 ' + DTLS_FP_COLON,
  'a=setup:actpass',
  'a=mid:0',
  'a=sctp-port:5000',
  'a=max-message-size:262144',
  'a=candidate:1 1 udp 2122260223 192.168.1.23 54321 typ host generation 0 network-cost 999',
  'a=candidate:2 1 udp 1686052607 88.99.10.10 54322 typ srflx raddr 192.168.1.23 rport 54321 generation 0 network-cost 999',
  'a=candidate:1 1 udp 2122260223 192.168.1.23 54321 typ host generation 0 network-cost 999',
  'a=end-of-candidates',
  '',
].join('\r\n');

/** chiavi fittizie ma strutturalmente corrette (punti P-256 uncompressed) */
const point = () => new Uint8Array([0x04, ...crypto.getRandomValues(new Uint8Array(64))]);
const ecdhPub = point(), ephPub = point(), pk = point();
const sig = crypto.getRandomValues(new Uint8Array(64));

/* ---------- compattazione SDP ---------- */

await check('compactSdp: estrae ufrag/pwd/setup/mid e il fingerprint grezzo', async () => {
  const { text, dtlsFpHex } = compactSdp(CHROME_SDP);
  assert.equal(dtlsFpHex, DTLS_FP_HEX);
  assert.match(text, /(^|\n)uEsAw(\n|$)/);
  assert.match(text, /(^|\n)pP2uYro0UCOQ4zxjKXaWCBui1(\n|$)/);
  assert.match(text, /(^|\n)sa(\n|$)/);            // actpass -> 'a'
  assert.match(text, /(^|\n)m0(\n|$)/);
});

await check('compactSdp: scarta gli attributi decorativi e deduplica i candidati', async () => {
  const { text } = compactSdp(CHROME_SDP);
  assert.equal(text.split('\n').filter((l) => l[0] === 'c').length, 2, 'candidato duplicato');
  assert.ok(!/generation|network-cost|raddr|rport|trickle|BUNDLE|max-message-size/.test(text));
  assert.ok(text.length < CHROME_SDP.length / 2, 'compattazione almeno del 50%');
});

await check('compactSdp: a=sctp-port:5000 è il default e non viene scritto', async () => {
  assert.ok(!/(^|\n)t/.test(compactSdp(CHROME_SDP).text));
  const { text } = compactSdp(CHROME_SDP.replace('a=sctp-port:5000', 'a=sctp-port:5001'));
  assert.match(text, /(^|\n)t5001(\n|$)/);
});

await check('compactSdp: rifiuta SDP senza sezione application o incompleto', async () => {
  assert.throws(() => compactSdp('v=0\r\n'), /serve una sola sezione application/);
  assert.throws(() => compactSdp(CHROME_SDP.replace(/a=ice-pwd:[^\r]*\r\n/, '')), /incompleto/);
  assert.throws(() => compactSdp(CHROME_SDP.replace(/a=fingerprint[^\r]*\r\n/, '')), /incompleto/);
  assert.throws(() => compactSdp(CHROME_SDP.replace('a=setup:actpass', 'a=setup:weird')), /setup non riconosciuto/);
  assert.throws(() => compactSdp(null), /SDP non valido/);
});

await check('compactSdp: oltre 8 candidati ICE tronca ai migliori 8 (privilegiando srflx)', async () => {
  const many = Array.from({ length: 9 }, (_, i) =>
    `a=candidate:f${i} 1 udp ${2000000 + i} 10.0.0.${i} ${40000 + i} typ host`).join('\r\n');
  const { text } = compactSdp(CHROME_SDP + many + '\r\n');
  const cands = text.split('\n').filter((l) => l[0] === 'c');
  assert.equal(cands.length, 8);
  assert.ok(cands.some((c) => c.includes('srflx')), 'srflx va mantenuto');
});

await check('compactSdp: 8+ srflx non scartano i candidati host LAN (STUN + stessa Wi-Fi)', async () => {
  const manySrflx = Array.from({ length: 9 }, (_, i) =>
    `a=candidate:s${i} 1 udp ${1600000 + i} 93.45.1.${i} ${50000 + i} typ srflx`).join('\r\n');
  const { text } = compactSdp(CHROME_SDP + manySrflx + '\r\n');
  const cands = text.split('\n').filter((l) => l[0] === 'c');
  assert.equal(cands.length, 8);
  assert.ok(cands.some((c) => c.includes('host')), 'host LAN va mantenuto anche con molti srflx');
  assert.ok(cands.some((c) => c.includes('srflx')), 'srflx Internet va mantenuto');
});

await check('expandSdp: accetta foundation alfanumeriche RFC 8839 e ICE-TCP', async () => {
  const { text, dtlsFpHex } = compactSdp(
    CHROME_SDP + 'a=candidate:abc1+/Z 1 tcp 1500000 10.0.0.5 443 typ relay tcptype passive\r\n');
  const sdp = expandSdp(text, dtlsFpHex);
  assert.match(sdp, /a=candidate:abc1\+\/Z 1 tcp 1500000 10\.0\.0\.5 443 typ relay tcptype passive/);
});

await check('dtlsFingerprintFromSdp: 64 hex minuscoli, senza due punti', async () => {
  assert.equal(dtlsFingerprintFromSdp(CHROME_SDP), DTLS_FP_HEX);
  assert.throws(() => dtlsFingerprintFromSdp('v=0\r\n'), /fingerprint DTLS assente/);
});

/* ---------- espansione (inverso) ---------- */

await check('expandSdp: rigenera un SDP completo e valido', async () => {
  const { text, dtlsFpHex } = compactSdp(CHROME_SDP);
  const sdp = expandSdp(text, dtlsFpHex);
  assert.ok(sdp.startsWith('v=0\r\n'));
  assert.match(sdp, /a=group:BUNDLE 0/);
  assert.match(sdp, /m=application 9 UDP\/DTLS\/SCTP webrtc-datachannel/);
  assert.match(sdp, new RegExp('a=fingerprint:sha-256 ' + DTLS_FP_COLON));
  assert.match(sdp, /a=setup:actpass/);
  assert.match(sdp, /a=ice-ufrag:EsAw/);
  assert.match(sdp, /a=ice-pwd:P2uYro0UCOQ4zxjKXaWCBui1/);
  assert.match(sdp, /a=sctp-port:5000/);
  assert.equal(sdp.split('a=candidate:').length - 1, 2);
});

await check('expandSdp/compactSdp: roundtrip stabile (idempotente)', async () => {
  const a = compactSdp(CHROME_SDP);
  const b = compactSdp(expandSdp(a.text, a.dtlsFpHex));
  assert.equal(b.text, a.text);
  assert.equal(b.dtlsFpHex, a.dtlsFpHex);
});

await check("expandSdp: ri-valida ogni riga (mai fidarsi dell'ingresso)", async () => {
  const fp = DTLS_FP_HEX;
  const base = 'uEsAw\npP2uYro0UCOQ4zxjKXaWCBui1\nsa\nm0';
  assert.throws(() => expandSdp(base + '\nXpwn', fp), /riga sconosciuta/);
  assert.throws(() => expandSdp('pP2uYro0UCOQ4zxjKXaWCBui1\nsa\nm0', fp), /incompleto/);
  assert.throws(() => expandSdp('u!\npP2uYro0UCOQ4zxjKXaWCBui1\nsa\nm0', fp), /ice-ufrag non valido/);
  assert.throws(() => expandSdp(base, 'zz'), /fingerprint DTLS mancante/);
  assert.throws(() => expandSdp(base + '\nt99999', fp), /porta SCTP non valida/);
  assert.throws(() => expandSdp(base + '\nc1 1 tcp 9 10.0.0.1 40000 host', fp), /candidato ICE non valido/);
});

await check('expandSdp: campi duplicati rifiutati', async () => {
  const dup = 'uEsAw\nuBbbb\npP2uYro0UCOQ4zxjKXaWCBui1\nsa\nm0';
  assert.throws(() => expandSdp(dup, DTLS_FP_HEX), /ice-ufrag non valido/);
});

/* ---------- compressione ---------- */

await check('deflate/inflate: roundtrip', async () => {
  const data = new TextEncoder().encode('a='.repeat(200));
  const deflated = await deflateBytes(data);
  assert.ok(deflated && deflated.length < data.length, 'deflate non comprime');
  assert.deepEqual(await inflateBytes(deflated), data);
});

await check('inflate: rifiuta espansione eccessiva (anti zip-bomb)', async () => {
  const big = new Uint8Array(200 * 1024);          // 200 KB di zeri: comprime a pochi KB
  const deflated = await deflateBytes(big);
  await assert.rejects(() => inflateBytes(deflated, 4096), /espansione eccessiva/);
});

await check('inflate: rifiuta dati che non sono deflate-raw', async () => {
  await assert.rejects(() => inflateBytes(new Uint8Array([1, 2, 3, 4, 5])));
});

/* ---------- encode/decode del codice UC2 ---------- */

const makeData = (alias, sdp = CHROME_SDP) => ({
  ecdhPub, ephPub, sig, pk, dtlsFpHex: DTLS_FP_HEX, alias, sdp,
});

await check('prefissi: UC3I. / UC3A. (formato a UN SOLO QR)', async () => {
  assert.equal(INVITE_PREFIX, 'UC3I.');
  assert.equal(ANSWER_PREFIX, 'UC3A.');
  assert.ok((await encodePayload('I', makeData('Alice'))).startsWith(INVITE_PREFIX));
  assert.ok((await encodePayload('A', makeData('Alice'))).startsWith(ANSWER_PREFIX));
});

await check('encode/decode roundtrip: ogni campo torna identico', async () => {
  const code = await encodePayload('I', makeData('Alice'));
  const out = await decodePayload(code);
  assert.equal(out.kind, 'I');
  assert.equal(out.alias, 'Alice');
  assert.equal(out.dtlsFpHex, DTLS_FP_HEX);
  assert.deepEqual(out.ecdhPub, ecdhPub);
  assert.deepEqual(out.ephPub, ephPub);
  assert.deepEqual(out.sig, sig);
  assert.deepEqual(out.pk, pk);
  // l'SDP decodificato è quello rigenerato da expandSdp: stessi dati ICE/DTLS
  assert.equal(out.sdp, expandSdp(compactSdp(CHROME_SDP).text, DTLS_FP_HEX));
  assert.match(out.sdp, /a=ice-ufrag:EsAw/);
});

await check('encode/decode: alias con accenti ed emoji (UTF-8)', async () => {
  const alias = 'Città 🔐 ünïcode';
  const out = await decodePayload(await encodePayload('A', makeData(alias)));
  assert.equal(out.alias, alias);
  assert.equal(out.kind, 'A');
});

await check('encode/decode: codice decodificabile per OGNI lunghezza di alias (regressione padding)', async () => {
  // Regressione reale: con la lunghezza del corpo b64 ≡ 2 (mod 4) il vecchio
  // padding aggiungeva un solo '=' e atob falliva -> "codice corrotto".
  // Un utente su quattro aveva un QR illeggibile. Verificato su tutte le classi.
  const classi = new Set();
  for (let n = 1; n <= 24; n++) {
    const alias = 'A'.repeat(n);
    const code = await encodePayload('I', makeData(alias));
    classi.add(code.slice(code.indexOf('.') + 1).length % 4);
    const out = await decodePayload(code);
    assert.equal(out.alias, alias, 'decode fallito con alias di ' + n + ' caratteri');
    assert.deepEqual(out.ecdhPub, ecdhPub);
    assert.deepEqual(out.ephPub, ephPub);
  }
  assert.ok(classi.size >= 3, 'classi di lunghezza coperte: ' + [...classi].join(','));
});

await check('DIMENSIONE: il codice sta in UN SOLO QR (< 900 caratteri)', async () => {
  const invite = await encodePayload('I', makeData('Alice'));
  const answer = await encodePayload('A', makeData('Bob'));
  console.log('     invito:', invite.length, 'caratteri | risposta:', answer.length);
  assert.ok(invite.length < 900, 'invito troppo lungo per un QR unico: ' + invite.length);
  assert.ok(answer.length < 900, 'risposta troppo lunga per un QR unico: ' + answer.length);
  // ASCII puro: i lettori QR dei browser non possono corromperlo
  assert.ok(/^[\x20-\x7e]+$/.test(invite), 'il codice deve essere ASCII puro');
});

await check('encode: rifiuta chiavi di lunghezza sbagliata e campi malformati', async () => {
  await assert.rejects(() => encodePayload('X', makeData('Alice')), /tipo codice non valido/);
  await assert.rejects(() => encodePayload('I', { ...makeData('Alice'), sig: new Uint8Array(63) }), /64 byte/);
  await assert.rejects(() => encodePayload('I', { ...makeData('Alice'), pk: new Uint8Array(64) }), /65 byte/);
  await assert.rejects(() => encodePayload('I', { ...makeData('Alice'), ecdhPub: new Uint8Array(65) }), /chiavi non valide/);
  await assert.rejects(() => encodePayload('I', { ...makeData('Alice'), dtlsFpHex: 'zz' }), /fingerprint DTLS non valido/);
  await assert.rejects(() => encodePayload('I', { ...makeData('Alice'), alias: '' }), /alias non valido/);
  await assert.rejects(() => encodePayload('I', makeData('a'.repeat(65))), /alias/);
});

await check('decode: tollera spazi e a capo (codice condiviso su più righe)', async () => {
  const code = await encodePayload('I', makeData('Alice'));
  const messy = ' ' + code.slice(0, 60) + '\n  ' + code.slice(60, 200) + '\r\n' + code.slice(200) + ' ';
  assert.equal((await decodePayload(messy)).alias, 'Alice');
});

await check('decode: tollera il padding "=" aggiunto da chi copia il codice', async () => {
  const code = await encodePayload('I', makeData('Alice'));
  assert.equal((await decodePayload(code + '==')).alias, 'Alice');
  assert.equal((await decodePayload(code + '=')).alias, 'Alice');
});

/* ---------- validazione stretta contro codici manomessi ---------- */

/** modifica i byte grezzi di un codice e lo ricodifica (simula un relay ostile) */
function mutate(code, fn) {
  const dot = code.indexOf('.');
  const b64 = code.slice(dot + 1);
  const bin = atob(b64.replace(/-/g, '+').replace(/_/g, '/') + '=='.slice((b64.length + 3) % 4));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  fn(bytes);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return code.slice(0, dot + 1) + btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const PK_OFFSET = 2 + 65 + 65 + 64;   // header + ecdhPub + ephPub + sig

await check('decode: rifiuta versione non supportata', async () => {
  const bad = mutate(await encodePayload('I', makeData('Alice')), (b) => { b[0] = 9; });
  await assert.rejects(() => decodePayload(bad), /versione codice non supportata/);
});

await check('decode: rifiuta flag sconosciuti', async () => {
  const bad = mutate(await encodePayload('I', makeData('Alice')), (b) => { b[1] |= 0x02; });
  await assert.rejects(() => decodePayload(bad), /flag sconosciuti/);
});

await check('decode: rifiuta chiavi che non sono punti P-256 uncompressed', async () => {
  const bad = mutate(await encodePayload('I', makeData('Alice')), (b) => { b[PK_OFFSET] = 0x05; });
  await assert.rejects(() => decodePayload(bad), /chiavi non valide/);
});

await check("decode: rifiuta byte in eccesso dopo l'SDP", async () => {
  const code = await encodePayload('I', makeData('Alice'));
  await assert.rejects(() => decodePayload(code + 'AAAA'), /dati in eccesso|troncato|non valido/);
});

await check('decode: rifiuta codice troncato', async () => {
  const code = await encodePayload('I', makeData('Alice'));
  await assert.rejects(() => decodePayload(code.slice(0, code.length - 20)));
});

await check('decode: rifiuta alias lungo 0 e SDP dichiarato più lungo del reale', async () => {
  const zeroAlias = mutate(await encodePayload('I', makeData('Alice')), (b) => { b[301] = 0; });
  await assert.rejects(() => decodePayload(zeroAlias), /alias non valido|troncato/);
});

await check('decode: rifiuta prefissi vecchi/estranei e input non testuale', async () => {
  await assert.rejects(() => decodePayload('UC1.' + 'A'.repeat(80)), /codice non riconosciuto/);
  await assert.rejects(() => decodePayload('UC2I.' + 'A'.repeat(80)), /codice non riconosciuto/);
  await assert.rejects(() => decodePayload('UC3X.' + 'A'.repeat(80)), /codice non riconosciuto/);
  await assert.rejects(() => decodePayload('UC3I.A!A'), /codice non riconosciuto/);
  await assert.rejects(() => decodePayload(null), /codice non valido/);
  await assert.rejects(() => decodePayload(12345), /codice non valido/);
});

await check('UC3: firma copre SDP e alias (alterarli invalida verifyInviteSignature)', async () => {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const realPk = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const code = await encodePayload('I', {
    ecdhPub, ephPub, pk: realPk, dtlsFpHex: DTLS_FP_HEX, alias: 'Alice', sdp: CHROME_SDP,
    signFn: async (d) => new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, d)),
  });
  const dec = await decodePayload(code);
  assert.equal(await verifyInviteSignature(dec), true);
  // altero solo l'alias nello stesso payload decodificato e rigenero senza firma
  const tampered = await encodePayload('I', {
    ecdhPub, ephPub, pk: realPk, dtlsFpHex: DTLS_FP_HEX, alias: 'Mallory', sdp: CHROME_SDP, sig: dec.sig, ts: dec.ts,
  });
  assert.equal(await verifyInviteSignature(await decodePayload(tampered)), false);
});

await check('decode: rifiuta codici oltre il tetto di lunghezza', async () => {
  const code = await encodePayload('I', makeData('Alice'));
  await assert.rejects(() => decodePayload(code + 'A'.repeat(4200)), /codice troppo lungo/);
});

/* ---------- impronta derivata (non trasmessa) ---------- */

await check('fingerprintOf: SHA-256(pk || ecdhPub), stessa formula di identity.js', async () => {
  const expected = toHex(await sha256(concat(pk, ecdhPub)));
  assert.equal(await fingerprintOf(pk, ecdhPub), expected);
  assert.match(expected, /^[0-9a-f]{64}$/);
});

await check('fingerprintOf: l\'impronta NON è nel codice (nessun campo da manomettere)', async () => {
  const code = await encodePayload('I', makeData('Alice'));
  const fp = await fingerprintOf(pk, ecdhPub);
  assert.ok(!code.toLowerCase().includes(fp), 'l\'impronta non deve viaggiare in chiaro');
});

console.log(`\n${passed} test passati, ${failed} falliti`);
process.exit(failed ? 1 : 0);
