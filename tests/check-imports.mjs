/**
 * Verifica statica del grafo degli import: ogni import nominato deve
 * esistere davvero nel modulo di destinazione. Fallisce al primo errore.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '..', 'public', 'js');

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else if (name.endsWith('.js')) out.push(p);
  }
  return out;
}

// esporta ciò che ogni file esporta (ricerca statica, sufficiente qui)
function exportsOf(src) {
  const names = new Set();
  const re1 = /export\s+(?:async\s+)?(?:const|function|class|let|var)\s+(\w+)/g;
  let m;
  while ((m = re1.exec(src))) names.add(m[1]);
  const re2 = /export\s*\{([^}]+)\}/g;
  while ((m = re2.exec(src))) {
    for (const piece of m[1].split(',')) {
      const n = piece.trim().split(/\s+as\s+/).pop().trim();
      if (n) names.add(n);
    }
  }
  const re3 = /export\s+default/g;
  if (re3.test(src)) names.add('default');
  return names;
}

let bad = 0;
for (const file of walk(ROOT)) {
  const src = readFileSync(file, 'utf8');
  const re = /import\s+([^;]+?)\s+from\s+['"]([^'"]+)['"]/g;
  let m;
  while ((m = re.exec(src))) {
    const clause = m[1];
    const mod = m[2];
    if (!mod.startsWith('.')) continue; // nessun modulo esterno previsto
    const target = resolve(dirname(file), mod);
    let src2;
    try {
      src2 = readFileSync(target, 'utf8');
    } catch {
      console.error('FILE MANCANTE:', file, '->', mod);
      bad++;
      continue;
    }
    const ex = exportsOf(src2);
    // estrai i nomi importati: { a, b as c } oppure * as ns o default
    const inner = clause.replace(/^[{]/, '').replace(/[}]$/, '');
    if (clause.includes('{')) {
      const names = inner.replace(/^.*\{/, '').replace(/\}.*$/, '').split(',');
      for (const raw of names) {
        const n = raw.trim().split(/\s+as\s+/)[0].trim();
        if (!n) continue;
        if (!ex.has(n)) {
          console.error('IMPORT MANCANTE:', file, 'importa', n, 'da', mod);
          bad++;
        }
      }
    }
  }
}
console.log(bad ? `PROBLEMI: ${bad}` : 'grafo import OK');
process.exit(bad ? 1 : 0);
