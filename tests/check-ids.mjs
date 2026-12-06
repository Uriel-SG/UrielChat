import { readFileSync } from 'node:fs';

// percorsi relativi al file: il test deve girare anche in CI (Linux), non solo su questo PC
const js = readFileSync(new URL('../public/js/main.js', import.meta.url), 'utf8');
const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');

const used = [...new Set([...js.matchAll(/\$\('([a-zA-Z0-9-]+)'\)/g)].map((m) => m[1]))];
const htmlIds = new Set([...html.matchAll(/id="([^"]+)"/g)].map((m) => m[1]));
const missing = used.filter((id) => !htmlIds.has(id));
console.log('ID usati in JS:', used.length);
console.log('MANCANTI in HTML:', missing.length ? missing.join(', ') : 'nessuno');
process.exit(missing.length ? 1 : 0);
