# Push server di UrielChat (notifiche ad app chiusa) — opzionale

**L'app funziona senza questo.** La funzione è **spenta di default** e si attiva
solo dalle Impostazioni, dove la spiegazione è scritta in chiaro. Serve a un solo
scopo: se un contatto salvato ti chiama, il tuo telefono può mostrare un avviso
**anche ad app chiusa**.

## Cosa vede (e non vede) questo server

- **Non vede i messaggi** e non partecipa alla chat: la connessione resta
  peer-to-peer cifrata end-to-end.
- Vede **metadati**: *un* dispositivo autorizzato ha chiesto di svegliarne un
  altro, e quando. Nient'altro: niente nomi, niente impronte, niente chiavi.
- La notifica parte **vuota**: nemmeno il servizio push del browser (Google,
  Mozilla, Apple) ha qualcosa da leggere. Aprendo l'app vedi chi ti sta chiamando.
- **Autorizzazione senza identità**: per ogni contatto c'è un "token di
  sveglia" derivato dai vostri segreti ECDH e **legato a chi va svegliato**
  (A→B e B→A sono token diversi, così se entrambi attivate l'opzione nessuno
  sovrascrive la registrazione dell'altro). Il tuo dispositivo registra solo
  `sha256(token)`; chi ti chiama presenta il token. Il server non può inventarsi
  un token valido, non può risalire ai due contatti, non può leggerti.
- L'endpoint push è accettato **solo** verso i servizi push ufficiali: così il
  server non può essere usato per colpire indirizzi interni (SSRF).

## Costi

Piano **gratuito** di Cloudflare Workers (100.000 richieste/giorno) + una KV
namespace (1 GB gratuito). Per un uso normale non si paga nulla.

## Attivazione (una volta sola, ~5 minuti)

```bash
cd urielchat

# 1) genera le chiavi VAPID (script incluso, nessuna dipendenza)
npm run vapid
#   → stampa la CHIAVE PUBBLICA (da incollare nell'app)
#   → stampa il JWK PRIVATO (secret del Worker: non condividerlo mai)

# da qui in poi si lavora nella cartella del Worker
cd worker

# 2) crea la KV e copiane l'id dentro wrangler.push.toml (campo id = "...")
npx wrangler kv namespace create PUSH

# 3) carica i tre secret
npx wrangler secret put VAPID_PUBLIC      -c wrangler.push.toml
npx wrangler secret put VAPID_PRIVATE_JWK -c wrangler.push.toml
npx wrangler secret put VAPID_SUBJECT     -c wrangler.push.toml   # es. mailto:tuo@indirizzo

# 4) pubblica il Worker
npx wrangler deploy -c wrangler.push.toml
```

Wrangler stampa un URL tipo `https://urielchat-push.<tuo-subdominio>.workers.dev`.

## Nell'app

1. Impostazioni → **Notifiche ad app chiusa (opzionale)**.
2. Incolla **URL del Worker** e **chiave pubblica VAPID**.
3. Attiva l'interruttore e concedi il permesso alle notifiche.
4. Lo stato deve dire: *"✓ Attiva e server raggiungibile"*.

Da quel momento, quando chiami un contatto salvato, l'app manda al tuo Worker la
richiesta di sveglia: se l'altro dispositivo ha attivato l'opzione, riceve
l'avviso anche ad app chiusa. Toccando l'avviso si apre l'app, e la chiamata si
completa lì (chi chiama insiste per diversi minuti, quindi c'è tempo).

## Note pratiche

- Serve **a entrambi**: chi vuole essere svegliato attiva l'opzione (registra
  la propria sottoscrizione); chi chiama deve averla attiva **sullo stesso
  server**, perché è da lì che parte la sveglia. Se chi chiama non l'ha
  attivata, oppure usate due server diversi, la sveglia non parte (resta lo
  squillo ad app aperta).
- I contatti **senza chiave di scambio** (`ecdhPub`, quelli salvati prima della
  Fase 12) non sono richiamabili: serve una connessione con QR, poi si aggiorna.
- Le sottoscrizioni push **scadono**: il server le ripulisce quando il servizio
  push risponde `410` e l'app lo registra; basta riattivare l'interruttore per
  rinnovarle.
- Su **iOS/iPadOS** l'opzione funziona solo con la PWA **installata** nella
  schermata Home (iOS 16.4+).
- Se disattivi l'opzione (o usi "Cancella tutto dal dispositivo"), l'app si
  **disiscrive** dal server: nessuno potrà più svegliare quel dispositivo.

## Verifiche automatiche

`npm test` include due suite dedicate: `tests/push.test.mjs` (VAPID firmato
ES256 verificato per davvero, anti-SSRF, autorizzazione, push vuoto, rate limit)
e `tests/push-client.test.mjs` (token direzionale calcolato da entrambi i lati,
integrazione client↔Worker, disiscrizione). Per provare il server in locale:
`npm run dev` e il modulo è montato su `https://localhost:8443/push/*`.
