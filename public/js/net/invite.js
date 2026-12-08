/**
 * UrielChat — codifica dell'invito/risposta (formato UC3, un solo QR).
 *
 *   UC3I.<base64url( versione(3) || flags || corpo )>  invito   (host -> peer)
 *   UC3A.<base64url( versione(3) || flags || corpo )>  risposta (peer -> host)
 *
 * Novità UC3: la firma ECDSA copre l'intero transcript canonico (tipo I/A,
 * chiavi, fingerprint DTLS, timestamp ts, alias e hash dell'SDP compatto).
 */

import { toHex, fromHex, concat, sha256, enc, dec } from '../crypto/util.js';
import { sanitizeAlias } from '../crypto/identity.js';
import { uc3SignedData, verifyHandshakeSig } from '../crypto/session.js';

export const INVITE_PREFIX = 'UC3I.';
export const ANSWER_PREFIX = 'UC3A.';
const VERSION = 3;
const FLAG_DEFLATE = 1;
const MAX_ALIAS = 64;
const MAX_SDP = 4096;
const MAX_TEXT = 4096;
const MAX_INFLATED = 32 * 1024;
const MAX_CANDIDATES = 8;

const LEN_ECDH = 65;   // punto P-256 uncompressed (0x04 || X || Y)
const LEN_EPH = 65;
const LEN_SIG = 64;    // ECDSA r||s
const LEN_PK = 65;
const LEN_FP = 32;     // fingerprint DTLS sha-256
const LEN_TS = 8;      // float64 epoch ms
const HEAD = LEN_ECDH + LEN_EPH + LEN_SIG + LEN_PK + LEN_FP + LEN_TS;   // 299 byte fissi

/* ---------- compressione (con fallback: il QR unico resta anche senza) ---------- */

export async function deflateBytes(bytes) {
  if (typeof CompressionStream !== 'function') return null;   // browser vecchio
  try {
    const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate-raw'));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  } catch {
    return null;
  }
}

/**
 * Decomprime con un TETTO sull'output: un payload ostile di pochi KB potrebbe
 * espandersi a dismisura (zip-bomb). Oltre MAX_INFLATED si annulla il flusso.
 */
export async function inflateBytes(bytes, maxOut = MAX_INFLATED) {
  if (typeof DecompressionStream !== 'function') throw new Error('compressione non supportata');
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxOut) {
      await reader.cancel();
      throw new Error('payload compresso illegale (espansione eccessiva)');
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.byteLength; }
  return out;
}

/* ---------- base64url ---------- */

function b64u(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * base64url -> Uint8Array.
 * Il padding va aggiunto nella quantità ESATTA: `atob` tollera il padding
 * mancante (forgiving-base64) ma un '=' di troppo o di meno è un errore.
 * ('=='.slice((len+3)%4) è sbagliato: con len%4===2 aggiunge un solo '=')
 */
function unb64u(raw) {
  const s = String(raw).replace(/=+$/, '');   // il padding in ingresso è opzionale
  if (!/^[A-Za-z0-9_-]+$/.test(s)) throw new Error('base64url non valida');
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/* ---------- SDP compatto (reversibile) ---------- */

const SETUP_SHORT = { actpass: 'a', active: 'c', passive: 'p' };
const SETUP_LONG = { a: 'actpass', c: 'active', p: 'passive' };
const CAND_TYPES = new Set(['host', 'srflx', 'prflx', 'relay']);
// IPv4/IPv6 oppure nome mDNS (<uuid>.local): Chrome offusca così i candidati
// host quando la pagina non ha il permesso della fotocamera. Rifiutarli
// lascerebbe il codice SENZA candidati (STUN spento = default) e la
// connessione in LAN fallirebbe.
const ADDR_RE = /^(?:[0-9a-fA-F:.]+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.local)$/;

/**
 * SDP WebRTC -> { text, dtlsFpHex }. Mantiene SOLO ciò che serve a un
 * DataChannel: ufrag/pwd, setup, mid, porta SCTP e i candidati ICE
 * (deduplicati, senza attributi decorativi: generation/network-cost/ufrag/
 * tcptype/raddr hanno default o sono inutili).
 * Le righe di sessione (v/o/s/t), m=, c=, BUNDLE, a=sctp-port:5000 e
 * a=max-message-size sono costanti nel WebRTC dati: le rigenera expandSdp.
 * Il fingerprint DTLS esce in FORMA GREZZA (32 byte) nel corpo binario:
 * nel testo compatto costerebbe 64 caratteri esadecimali.
 */
export function compactSdp(sdp) {
  if (typeof sdp !== 'string' || sdp.length > 16384) throw new Error('SDP non valido');
  const lines = sdp.split(/\r?\n/);
  const mLines = lines.filter((l) => l.startsWith('m='));
  if (mLines.length !== 1 || !mLines[0].startsWith('m=application')) {
    throw new Error('SDP inatteso: serve una sola sezione application');
  }
  const out = [];
  const seen = new Map();
  let dtlsFpHex = null, haveSetup = false, haveUfrag = false, havePwd = false;

  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;

    if (line.startsWith('a=ice-ufrag:')) {
      if (!haveUfrag) { out.push('u' + line.slice(12)); haveUfrag = true; }
    } else if (line.startsWith('a=ice-pwd:')) {
      if (!havePwd) { out.push('p' + line.slice(10)); havePwd = true; }
    } else if (line.startsWith('a=fingerprint:sha-256 ')) {
      const hex = line.slice(22).replace(/:/g, '').toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error('fingerprint DTLS non valido');
      if (!dtlsFpHex) dtlsFpHex = hex;
    } else if (line.startsWith('a=setup:')) {
      const short = SETUP_SHORT[line.slice(8)];
      if (!short) throw new Error('setup non riconosciuto');
      if (!haveSetup) { out.push('s' + short); haveSetup = true; }
    } else if (line.startsWith('a=mid:')) {
      out.push('m' + line.slice(6));
    } else if (line.startsWith('a=sctp-port:')) {
      if (line.slice(12) !== '5000') out.push('t' + line.slice(12));
    } else if (line.startsWith('a=candidate:')) {
      const c = compactCandidate(line.slice(12));
      if (c) {
        const prev = seen.get(c.dedupKey);
        if (!prev || c.score > prev.score) seen.set(c.dedupKey, c);
      }
    }
  }

  if (!haveUfrag || !havePwd || !dtlsFpHex || !haveSetup) {
    throw new Error('SDP incompleto per il DataChannel');
  }
  const all = [...seen.values()];
  const ext = all.filter((c) => c.type !== 'host').sort((a, b) => b.score - a.score);
  const lan = all.filter((c) => c.type === 'host').sort((a, b) => b.score - a.score);
  const half = Math.floor(MAX_CANDIDATES / 2);
  const picked = [...ext.slice(0, half), ...lan.slice(0, half)];
  const rest = [...ext.slice(half), ...lan.slice(half)].sort((a, b) => b.score - a.score);
  for (const c of rest) {
    if (picked.length >= MAX_CANDIDATES) break;
    picked.push(c);
  }
  picked.sort((a, b) => b.score - a.score);
  for (const c of picked) out.push('c' + c.text);
  return { text: out.join('\n'), dtlsFpHex };
}

/** candidato ICE -> { score, type, dedupKey, text } (o null) */
function compactCandidate(body) {
  const f = body.split(/\s+/);
  if (f.length < 8) return null;
  const [foundation, comp, protoRaw, prio, addr, port, typWord, type] = f;
  const proto = protoRaw.toLowerCase();
  if (proto !== 'udp' && proto !== 'tcp') return null;
  if (!/^[A-Za-z0-9+/]{1,32}$/.test(foundation)) return null;
  if (typWord !== 'typ' || !CAND_TYPES.has(type)) return null;
  if (!/^\d+$/.test(comp) || !/^\d+$/.test(prio) || !/^\d+$/.test(port)) return null;
  if (!ADDR_RE.test(addr) || addr.length > 64) return null;
  let tcpSuffix = '';
  if (proto === 'tcp') {
    const idx = f.indexOf('tcptype', 8);
    const tt = idx !== -1 ? f[idx + 1] : '';
    if (!/^(active|passive|so)$/.test(tt || '')) return null;
    tcpSuffix = ' ' + tt;
  }
  const boost = (type === 'relay' ? 2e10 : type === 'srflx' ? 1e10 : 0) + (proto === 'udp' ? 1e9 : 0);
  return {
    score: Number(prio) + boost,
    type,
    dedupKey: `${proto} ${addr} ${port} ${type}${tcpSuffix}`,
    text: `${foundation} ${comp} ${proto} ${prio} ${addr} ${port} ${type}${tcpSuffix}`,
  };
}

/* ---------- SDP compatto -> SDP completo ---------- */

/**
 * Estrae il fingerprint DTLS sha-256 dall'SDP come 64 caratteri esadecimali
 * (senza due punti). Nel codice UC2 viaggia in 32 byte grezzi: metà spazio.
 */
export function dtlsFingerprintFromSdp(sdp) {
  const m = /^a=fingerprint:sha-256\s+([0-9A-Fa-f:]{95})$/m.exec(String(sdp || ''));
  if (!m) throw new Error('fingerprint DTLS assente nell\'SDP');
  return m[1].replace(/:/g, '').toLowerCase();
}

/**
 * Inverso di compactSdp: rigenera un SDP valido per una sessione
 * solo-DataChannel. Le righe omesse sono costanti nel WebRTC dati
 * (Chrome/Firefox generano esattamente queste per un DataChannel).
 * Il fingerprint DTLS torna in forma esadecimale colonnata.
 */
export function expandSdp(text, dtlsFpHex) {
  if (typeof text !== 'string' || !text.length || text.length > MAX_SDP) {
    throw new Error('SDP compatto non valido');
  }
  const fp = String(dtlsFpHex || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(fp)) throw new Error('fingerprint DTLS mancante');

  let ufrag = null, pwd = null, setup = null, mid = null, port = '5000';
  const cands = [];

  for (const line of text.split('\n')) {
    if (!line) continue;
    const tag = line[0];
    const body = line.slice(1);
    if (tag === 'u') {
      if (ufrag || !/^[A-Za-z0-9+/]{4,32}$/.test(body)) throw new Error('ice-ufrag non valido');
      ufrag = body;
    } else if (tag === 'p') {
      if (pwd || !/^[A-Za-z0-9+/]{22,256}$/.test(body)) throw new Error('ice-pwd non valida');
      pwd = body;
    } else if (tag === 's') {
      if (setup || !SETUP_LONG[body]) throw new Error('setup non valido');
      setup = SETUP_LONG[body];
    } else if (tag === 'm') {
      if (mid || !/^[A-Za-z0-9]{1,8}$/.test(body)) throw new Error('mid non valido');
      mid = body;
    } else if (tag === 't') {
      if (!/^\d{1,5}$/.test(body) || Number(body) > 65535) throw new Error('porta SCTP non valida');
      port = body;
    } else if (tag === 'c') {
      if (cands.length >= MAX_CANDIDATES) throw new Error('troppi candidati ICE');
      const c = expandCandidate(body);
      if (!c) throw new Error('candidato ICE non valido');
      cands.push(c);
    } else {
      throw new Error('SDP compatto con riga sconosciuta');
    }
  }

  if (!ufrag || !pwd || !setup || !mid) throw new Error('SDP compatto incompleto');

  const fpColon = fp.match(/../g).map((b) => b.toUpperCase()).join(':');
  const lines = [
    'v=0',
    'o=- 0 0 IN IP4 127.0.0.1',
    's=-',
    't=0 0',
    'a=group:BUNDLE ' + mid,
    'a=msid-semantic: WMS',
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
    'c=IN IP4 0.0.0.0',
    'a=ice-ufrag:' + ufrag,
    'a=ice-pwd:' + pwd,
    'a=fingerprint:sha-256 ' + fpColon,
    'a=setup:' + setup,
    'a=mid:' + mid,
    'a=sctp-port:' + port,
    'a=max-message-size:262144',
    ...cands.map((c) => 'a=candidate:' + c),
    'a=end-of-candidates',
  ];
  return lines.join('\r\n') + '\r\n';
}

export const WSS_SDP_UFRAG = 'WSS0';
export const WSS_SDP_PWD = 'UrielChatWssOnlyMode0000';

/** Costruisce un SDP sintetico firmato per negoziare chat solo WSS (Tor / no-WebRTC). */
export function makeWssOnlySdp(dtlsFpHex, role = 'offer') {
  const fp = String(dtlsFpHex || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(fp)) throw new Error('nonce WSS non valido');
  const setup = role === 'answer' ? 'c' : 'a';
  return expandSdp(`u${WSS_SDP_UFRAG}\np${WSS_SDP_PWD}\ns${setup}\nm0`, fp);
}

/** Riconosce un SDP sintetico WSS-only decodificato dal payload UC3 firmato. */
export function isWssOnlySdp(sdp) {
  const s = String(sdp || '');
  return s.includes(`a=ice-ufrag:${WSS_SDP_UFRAG}\r\n`)
    && s.includes(`a=ice-pwd:${WSS_SDP_PWD}\r\n`);
}

/** ridà il corpo di a=candidate: validato di nuovo (RFC 8839 + ICE-TCP). */
function expandCandidate(body) {
  const f = body.split(' ');
  if (f.length !== 7 && f.length !== 8) return null;
  const [foundation, comp, proto, prio, addr, port, type, tcpType] = f;
  if ((proto !== 'udp' && proto !== 'tcp') || !CAND_TYPES.has(type)) return null;
  if (proto === 'udp' && f.length !== 7) return null;
  if (proto === 'tcp' && (f.length !== 8 || !/^(active|passive|so)$/.test(tcpType))) return null;
  if (!/^[A-Za-z0-9+/]{1,32}$/.test(foundation) || !/^\d+$/.test(comp) || !/^\d+$/.test(prio)) return null;
  if (!/^\d+$/.test(port) || Number(port) > 65535) return null;
  if (!ADDR_RE.test(addr) || addr.length > 64) return null;
  return proto === 'tcp'
    ? `${foundation} ${comp} tcp ${prio} ${addr} ${port} typ ${type} tcptype ${tcpType}`
    : `${foundation} ${comp} udp ${prio} ${addr} ${port} typ ${type}`;
}

/* ---------- encode/decode del codice (UC3) ---------- */

/**
 * Costruisce il codice UC3 da mostrare nel QR / da incollare.
 * @param kind  'I' invito (host) | 'A' risposta (chi si collega)
 * @param data  { ecdhPub, ephPub, pk, dtlsFpHex, alias, sdp, sig?, signFn?, ts? }
 */
export async function encodePayload(kind, data) {
  if (kind !== 'I' && kind !== 'A') throw new Error('tipo codice non valido');
  const { ecdhPub, ephPub, sig, signFn, pk, dtlsFpHex, alias, sdp } = data;
  if (ecdhPub?.length !== LEN_ECDH) throw new Error('ecdhPub deve essere 65 byte');
  if (ephPub?.length !== LEN_EPH) throw new Error('ephPub deve essere 65 byte');
  if (pk?.length !== LEN_PK) throw new Error('pk deve essere 65 byte');
  if (ecdhPub[0] !== 0x04 || ephPub[0] !== 0x04 || pk[0] !== 0x04) {
    throw new Error('chiavi non valide (punti P-256 uncompressed attesi)');
  }
  if (!/^[0-9a-f]{64}$/i.test(String(dtlsFpHex || ''))) throw new Error('fingerprint DTLS non valido');

  const cleanAlias = sanitizeAlias(alias);
  const aliasBytes = enc.encode(cleanAlias);
  if (aliasBytes.length > MAX_ALIAS) throw new Error('alias troppo lungo');

  const fpBytes = fromHex(String(dtlsFpHex).toLowerCase());
  const ts = Number.isFinite(data.ts) ? data.ts : Date.now();
  const tsBytes = new Uint8Array(LEN_TS);
  new DataView(tsBytes.buffer).setFloat64(0, ts, false);

  const { text: compact } = compactSdp(sdp);
  const compactBytes = enc.encode(compact);
  const compactSdpHash = await sha256(compactBytes);

  const signedData = uc3SignedData({
    kind, ecdhPub, ephPub, pk, dtlsFpBytes: fpBytes, tsBytes, aliasBytes, compactSdpHash,
  });
  const sigBytes = typeof signFn === 'function' ? await signFn(signedData) : sig;
  if (sigBytes?.length !== LEN_SIG) throw new Error('firma deve essere 64 byte');

  let sdpBytes = compactBytes;
  let flags = 0;
  const deflated = await deflateBytes(compactBytes);
  if (deflated && deflated.length < compactBytes.length) {
    sdpBytes = deflated;
    flags |= FLAG_DEFLATE;
  }
  if (sdpBytes.length > MAX_SDP) throw new Error('SDP troppo grande');

  const sdpLen = new Uint8Array(2);
  new DataView(sdpLen.buffer).setUint16(0, sdpBytes.length, false);

  const body = concat(
    Uint8Array.of(VERSION, flags),
    ecdhPub, ephPub, sigBytes, pk, fpBytes, tsBytes,
    Uint8Array.of(aliasBytes.length),
    aliasBytes,
    sdpLen, sdpBytes,
  );

  return 'UC3' + kind + '.' + b64u(body);
}

/**
 * Decodifica e VALIDA un codice UC3 incollato o scansionato.
 */
export async function decodePayload(text) {
  if (typeof text !== 'string') throw new Error('codice non valido');
  const clean = text.trim().replace(/\s+/g, '');
  if (clean.length > MAX_TEXT) throw new Error('codice troppo lungo');

  const m = clean.match(/^UC3([IA])\.([A-Za-z0-9_\-]+={0,2})$/);
  if (!m) throw new Error('codice non riconosciuto (atteso UC3I. o UC3A.)');
  const kind = m[1];

  let bytes;
  try { bytes = unb64u(m[2]); } catch { throw new Error('codice corrotto (base64url)'); }

  const min = 2 + HEAD + 1 + 1 + 2;
  if (bytes.length < min) throw new Error('codice troppo corto');
  if (bytes[0] !== VERSION) throw new Error('versione codice non supportata');
  const flags = bytes[1];
  if (flags & ~FLAG_DEFLATE) throw new Error('flag sconosciuti nel codice');

  let off = 2;
  const slice = (n) => {
    if (off + n > bytes.length) throw new Error('codice troncato');
    const part = bytes.slice(off, off + n);
    off += n;
    return part;
  };

  const ecdhPub = slice(LEN_ECDH);
  const ephPub = slice(LEN_EPH);
  const sig = slice(LEN_SIG);
  const pk = slice(LEN_PK);
  const fpBytes = slice(LEN_FP);
  const tsBytes = slice(LEN_TS);
  if (ecdhPub[0] !== 0x04 || ephPub[0] !== 0x04 || pk[0] !== 0x04) {
    throw new Error('chiavi non valide (punti P-256 attesi)');
  }
  const ts = new DataView(tsBytes.buffer, tsBytes.byteOffset, LEN_TS).getFloat64(0, false);
  if (!Number.isFinite(ts)) throw new Error('timestamp non valido');

  const aliasLen = slice(1)[0];
  if (aliasLen < 1 || aliasLen > MAX_ALIAS) throw new Error('alias non valido');
  if (off + aliasLen + 2 > bytes.length) throw new Error('codice troncato (alias)');
  const aliasBytes = slice(aliasLen);
  let alias;
  try { alias = dec.decode(aliasBytes); } catch { throw new Error('alias non decodificabile'); }
  alias = sanitizeAlias(alias);

  const sdpLen = new DataView(bytes.buffer, bytes.byteOffset + off, 2).getUint16(0, false);
  off += 2;
  if (sdpLen < 1 || sdpLen > MAX_SDP) throw new Error('lunghezza SDP non valida');
  if (off + sdpLen !== bytes.length) throw new Error('codice con dati in eccesso');
  const sdpRaw = slice(sdpLen);

  const compactBytes = (flags & FLAG_DEFLATE)
    ? await inflateBytes(sdpRaw)
    : sdpRaw;
  if (compactBytes.length > MAX_SDP) throw new Error('SDP decompresso troppo grande');

  const compact = dec.decode(compactBytes);
  const dtlsFpHex = toHex(fpBytes);
  const sdp = expandSdp(compact, dtlsFpHex);
  const wssOnly = isWssOnlySdp(sdp);
  const compactSdpHash = await sha256(compactBytes);
  const signedData = uc3SignedData({
    kind, ecdhPub, ephPub, pk, dtlsFpBytes: fpBytes, tsBytes, aliasBytes, compactSdpHash,
  });

  return { kind, ecdhPub, ephPub, sig, pk, dtlsFpHex, ts, alias, sdp, signedData, wssOnly };
}

/** Verifica firma ECDSA UC3 + finestra temporale di validità. Non lancia. */
export async function verifyInviteSignature(decoded, { maxAgeMs = 25 * 60 * 1000, now = Date.now() } = {}) {
  if (!decoded || !Number.isFinite(decoded.ts)) return false;
  if (maxAgeMs > 0 && ((now - decoded.ts) > maxAgeMs || (decoded.ts - now) > 60 * 1000)) {
    return false;
  }
  return verifyHandshakeSig(decoded);
}

/** impronta d'identità derivata dai dati FIRMATI del codice (vedi identity.js) */
export async function fingerprintOf(pk, ecdhPub) {
  return toHex(await sha256(concat(pk, ecdhPub)));
}



