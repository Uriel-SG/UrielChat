/**
 * UrielChat — trasferimento file/immagini P2P cifrato con stripping EXIF.
 */
export const MAX_FILE_BYTES = 5 * 1024 * 1024;
export const CHUNK_BYTES = 24 * 1024; // sta comodamente sotto limite SCTP + padding

/** Se è un'immagine, ridisegna su canvas per rimuovere al 100% i metadati EXIF/GPS. */
export async function prepareOutboundFile(file) {
  if (!file) throw new Error('nessun file selezionato');
  if (!file.size) throw new Error('file vuoto');
  if (file.type?.startsWith('image/') && typeof document !== 'undefined' && typeof createImageBitmap === 'function') {
    const bmp = await createImageBitmap(file);
    const maxSide = 1920;
    const scale = Math.min(1, maxSide / Math.max(bmp.width, bmp.height));
    const w = Math.max(1, Math.round(bmp.width * scale));
    const h = Math.max(1, Math.round(bmp.height * scale));
    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    canvas.getContext('2d').drawImage(bmp, 0, 0, w, h);
    bmp.close?.();
    const outType = file.type === 'image/png' ? 'image/png' : 'image/jpeg';
    const blob = await new Promise((r) => canvas.toBlob(r, outType, 0.88));
    if (!blob) throw new Error('conversione immagine fallita');
    const bytes = new Uint8Array(await blob.arrayBuffer());
    if (bytes.byteLength > MAX_FILE_BYTES) throw new Error('file troppo grande (max 5 MB)');
    return { name: file.name || 'immagine.jpg', mime: outType, bytes };
  }
  if (file.size > MAX_FILE_BYTES) throw new Error('file troppo grande (max 5 MB)');
  return {
    name: file.name || 'allegato',
    mime: file.type || 'application/octet-stream',
    bytes: new Uint8Array(await file.arrayBuffer()),
  };
}

export function chunkBytes(bytes, size = CHUNK_BYTES) {
  const chunks = [];
  for (let i = 0; i < bytes.length; i += size) chunks.push(bytes.subarray(i, i + size));
  return chunks;
}

export function reassembleChunks(chunks, total) {
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}
