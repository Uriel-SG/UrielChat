/**
 * UrielChat — citazioni: il riferimento al messaggio a cui si risponde.
 *
 * In memoria e in cronologia: { id, out, t, s } — `out` = l'ho scritto io.
 * In viaggio:                 { id, mine, t, s } — `mine` = l'ha scritto chi invia.
 * Le versioni precedenti ignorano il campo e mostrano la risposta senza citazione.
 *
 * `s` è solo un ripiego per chi non ha più l'originale: quando c'è, si mostra
 * SEMPRE quello locale, così nessuno può attribuirci parole mai scritte.
 */

export const REF_MAX_CHARS = 160;
const ID = /^[a-f0-9]{16}$/;
// m testo · i immagine · a audio · f file · l posizione · e a tempo · x eliminato
const KINDS = new Set(['m', 'i', 'a', 'f', 'l', 'e', 'x']);
const WITH_TEXT = new Set(['m', 'f']);

export function fileKind(mime) {
  if (String(mime || '').startsWith('image/')) return 'i';
  return String(mime || '').startsWith('audio/') ? 'a' : 'f';
}

/** Taglia senza spezzare le emoji. */
function clip(text) {
  const chars = [...String(text || '').replace(/\s+/g, ' ').trim()];
  return chars.length > REF_MAX_CHARS ? chars.slice(0, REF_MAX_CHARS - 1).join('') + '…' : chars.join('');
}

/** Riferimento a un messaggio. Di quelli a tempo non si copia mai il contenuto. */
export function makeRef({ id, out, kind, text = '', ttl = 0 }) {
  if (!ID.test(id || '')) return null;
  const t = ttl > 0 ? 'e' : kind;
  return { id, out: Boolean(out), t, s: WITH_TEXT.has(t) ? clip(text) : '' };
}

export function refToWire(ref) {
  return ref ? { id: ref.id, mine: ref.out, t: ref.t, s: ref.s } : undefined;
}

/** Dal contatto: ciò che non è valido si scarta, il messaggio resta. */
export function refFromWire(raw) {
  if (!raw || typeof raw !== 'object' || typeof raw.id !== 'string') return null;
  const id = raw.id.toLowerCase();
  if (!ID.test(id) || !KINDS.has(raw.t)) return null;
  return { id, out: !raw.mine, t: raw.t, s: WITH_TEXT.has(raw.t) && typeof raw.s === 'string' ? clip(raw.s) : '' };
}

/** Elimina dalle voci ogni copia del testo del messaggio `id`. */
export function scrubRefs(entries, id) {
  return entries.map((e) => (e?.re?.id === id ? { ...e, re: { ...e.re, t: 'x', s: '' } } : e));
}

/** Nuovo testo per il messaggio `id` (solo se scritto da `out`) e per chi lo cita. */
export function editEntries(entries, id, text, out) {
  if (!entries.some((e) => e?.id === id && e.t === 'm' && Boolean(e.out) === out)) return null;
  return entries.map((e) => {
    if (e.id === id) return { ...e, text, ed: true };
    if (e.re?.id === id && e.re.t === 'm') return { ...e, re: { ...e.re, s: clip(text) } };
    return e;
  });
}
