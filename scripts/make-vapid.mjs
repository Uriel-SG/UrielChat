/**
 * UrielChat — genera la coppia di chiavi VAPID per il mini push server.
 *
 * Uso:  npm run vapid
 *
 * Stampa:
 *  1. VAPID_PUBLIC  → chiave pubblica (base64url) da incollare NELL'APP, in
 *     Impostazioni → "Notifiche ad app chiusa";
 *  2. VAPID_PRIVATE_JWK → il JSON del JWK privato, da caricare come SECRET del
 *     Worker: non va mai messo nell'app né condiviso.
 *
 * Solo WebCrypto: nessuna dipendenza, nessun servizio esterno.
 */
const pair = await crypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
const privJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);

// la chiave pubblica deve essere il punto non compresso (65 byte) in base64url:
// è esattamente ciò che il browser si aspetta come applicationServerKey
const pubblica = Buffer.from(pubRaw).toString('base64url');

console.log('');
console.log('=== 1) CHIAVE PUBBLICA — incollala NELL\'APP (Impostazioni) ===');
console.log(pubblica);
console.log('');
console.log('=== 2) JWK PRIVATO — caricalo come SECRET del Worker (NON condividerlo) ===');
console.log(JSON.stringify(privJwk));
console.log('');
console.log('Comandi:');
console.log('  npx wrangler secret put VAPID_PUBLIC      -c wrangler.push.toml');
console.log('  npx wrangler secret put VAPID_PRIVATE_JWK -c wrangler.push.toml');
console.log('  npx wrangler secret put VAPID_SUBJECT     -c wrangler.push.toml   # mailto:tuo@indirizzo');
console.log('');
