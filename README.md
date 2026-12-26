<p align="center">
  <img src="public/icons/og-preview-v2.png" alt="UrielChat — Zero-Server Post-Quantum Encrypted P2P Chat" width="100%" />
</p>

<p align="center">
  <strong>Serverless, post-quantum hybrid, end-to-end encrypted P2P chat PWA.</strong><br />
  <a href="https://chat.urielsec.com">chat.urielsec.com</a> · <a href="https://urielchat.urielsec.com">urielchat.urielsec.com</a> · Zero accounts · Zero tracking · Zero message servers
</p>

---

**UrielChat** is an installable Progressive Web App (mobile-first and desktop ready) where messages, files, and images travel **directly device-to-device** over an encrypted WebRTC `DataChannel`. No central server ever sees, routes, or stores your conversations.

## Key Features

- **Post-Quantum Hybrid E2E Encryption (`ML-KEM-768` + Double Ratchet)**:
  - Authenticated initial `4×ECDH P-256` handshake with ECDSA signatures (`UC3I.` / `UC3A.`).
  - Automatic in-band upgrade to **FIPS 203 ML-KEM-768** (pure zero-dependency JS, anti-HNDL protection) mixed into the Double Ratchet root key.
  - Per-turn ephemeral DH ratchet (*Post-Compromise Security*), per-message HMAC symmetric ratchet (*forward secrecy*), `256`-byte fixed-block padding against traffic analysis, explicit key zeroization, and a `40`-bit MITM **Safety Number**.
- **100% Serverless Pairing & Direct Transport**:
  - First-time pairing fits in a **single QR code (`UC3`)** or copy/paste invite string — works completely offline on a local network or over STUN/TURN.
- **QR-less Reconnection for Saved Contacts**:
  - Contacts derive hourly rotating, opaque rendezvous room IDs (`HKDF(ECDH(I_a, I_b), epoch)`) carrying only authenticated ECIES envelopes (`UCB2.`) and ECDSA-signed rings (`UCR1.`).
  - Pluggable transports: **Public MQTT-over-WSS** (opaque `p/` topics), **Decentralized Nostr Relays (NIP-01)**, or self-hosted **Cloudflare Durable Objects** (`worker/src/node.mjs` / `relay.mjs`).
- **Federated `BYO-Wake` Closed-App Notifications (Opt-In, Off by Default)**:
  - Each user can point to their own Cloudflare Worker push endpoint; empty Web Push payloads wake the closed PWA while exchanging revocable per-contact capability tokens strictly E2E in chat.
- **Encrypted Local Vault & Device Lock**:
  - Private identity keys are **non-extractable** in IndexedDB.
  - Optional **App Lock** encrypts your contact book (`AES-256-GCM`) under a PIN (`PBKDF2-SHA256`, `210,000` iterations), with optional **WebAuthn PRF** hardware biometric unlock and a **Duress PIN** for silent local wipe.
- **E2E Media & Disappearing Messages**:
  - Encrypted chunked file/image transfer over the DataChannel with automatic **canvas EXIF stripping** and synchronized message TTLs.
  - Quoted replies and message editing, delivered later if the contact is offline.
- **Bilingual UI (`EN` / `IT`) & Zero Runtime Dependencies**:
  - Pure vanilla ES modules, zero external CDNs or build step, strict `Content-Security-Policy` (`script-src 'self'`, `frame-ancestors 'none'`), offline PWA app shell with local SHA-256 integrity check.

## Architecture Overview

1. **Handshake (`UC3I.` / `UC3A.`)**: Initiator and responder exchange a single compressed, ECDSA-signed payload containing identity/ephemeral P-256 keys, DTLS fingerprint, timestamp, alias, and ICE candidates.
2. **Direct Channel + Hybrid PQ Upgrade**: Once the WebRTC `DataChannel` opens, the peers perform an in-band `ML-KEM-768` exchange (`pq-init` → `pq-resp` → `pq-ack`) and mix the shared secret into the Double Ratchet root key.
3. **Reconnect Without QR**: Saved contacts exchange signed ring beacons (`UCR1.`) and encrypted offers/answers (`UCB2.`) in shared rotating rooms—never exposing chat history or plaintexts to signaling relays.

*(Italian overview available in [`COME-FUNZIONA.txt`](COME-FUNZIONA.txt).)*

## Security Model & Honest Limits

- **No XSS sinks**: Never uses `innerHTML` or `eval`; all user/peer strings render through `textContent` and DOM APIs; custom accessible modals replace native browser dialogs.
- **Untrusted transport**: Public MQTT brokers, Nostr relays, and HTTP/WS relays only ever see authenticated ciphertexts.
- **Honest trade-offs**:
  - Closed-app push requires an opt-in Web Push worker (`worker/README-push.md`), which observes wake timing metadata (never message contents).
  - Signaling relays observe participating IP addresses; strict CGNAT firewalls may require configuring custom STUN/TURN servers in Settings.
  - Chat history is strictly ephemeral in RAM and vanishes on disconnect or tab close.

## Local Development

```bash
npm install           # installs Playwright (dev/test only; app runtime has 0 deps)
npm run tls:locale    # one-time local self-signed HTTPS cert (needed for camera & PWA)
npm run dev           # serves https://localhost:8443
```

## Testing

```bash
npm test              # 17 offline unit & static security suites
npm run test:e2e      # 38 Playwright E2E tests (WebRTC chat, PQ upgrade, i18n, QR, ring, push, security)
```

Live public-broker verification (requires Internet):

```bash
npx playwright test --config=playwright.live.config.mjs --reporter=list
```

## Deployment

Publish **only `public/`** to Cloudflare Pages (supports `public/_headers` security policies):

```bash
npx wrangler pages deploy public --project-name urielchat
```

Optional self-hosted Durable Objects node (`RoomDO` + `WakeDO`): see [`worker/README-push.md`](worker/README-push.md) and [`worker/wrangler.node.toml`](worker/wrangler.node.toml).

## License

[MIT](LICENSE)
