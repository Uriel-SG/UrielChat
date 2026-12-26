/**
 * UrielChat — entry point dell'app.
 * Orchestrazione schermate, flussi host/join, chat, impostazioni.
 * Nessun framework: DOM API dirette. Messaggi renderizzati SOLO via
 * textContent (CSP senza inline e anti-XSS by design).
 */

import { createIdentity, loadIdentity, sanitizeAlias, exportIdentityKeys, importIdentityKeys } from './crypto/identity.js';
import { formatFingerprint, safetyNumber, toHex, enc, sha256 } from './crypto/util.js';
import { encryptMessage, decryptMessage, destroySession, mixPqSecret, beginPqUpgrade } from './crypto/session.js';
import {
  mlKem768KeyGen, mlKem768Encaps, mlKem768Decaps,
  ML_KEM_768_EK_BYTES, ML_KEM_768_CT_BYTES,
} from './crypto/ml-kem-768.js';
import { drawQr, createPeer, hasTurnServer } from './net/channel.js';
import { hostConnection, joinConnection } from './net/connect.js';
import { isWebRtcAvailable } from './net/wss-channel.js';
import {
  INVITE_PREFIX, ANSWER_PREFIX, decodePayload, fingerprintOf, verifyInviteSignature,
} from './net/invite.js';
import { canScanQr, ensureVideoPlaying, startScanLoop } from './scan.js';
import { RendezvousClient } from './net/rendezvous.js';
import { sealEnvelope, openEnvelope } from './net/envelope.js';
import { createRendezvousTransport } from './net/transport/index.js';
import { reachContact } from './net/rendezvous-flow.js';
import { RingListener } from './net/ring.js';
import { AnswerWatch } from './net/answer-watch.js';
import { makeRef, refToWire, refFromWire, fileKind, scrubRefs, editEntries } from './net/msg-ref.js';
import {
  enablePush, disablePush, unregisterContactPush, registerCapability, revokeCapability,
  pushBase, probePush, wakeContact, pushSupported, loadPushConfig, savePushConfig,
} from './net/push.js';
import { prepareOutboundFile, chunkBytes, reassembleChunks, MAX_FILE_BYTES } from './net/media.js';
import { dbWipeAll } from './store/db.js';
import {
  HISTORY_KEY, MAX_HISTORY_FILE_BYTES, isHistoryEnabled, setHistoryEnabled,
  hasContactHistory, loadContactHistory, appendHistoryEntry,
  deleteHistoryEntry, editHistoryEntry, clearContactHistory, replaceContactHistory,
  loadOutbox, saveOutbox, loadOutboxFile, forgetHistoryKey,
} from './store/history.js';
import {
  validateBackupPassword, encryptBackupPayload, decryptBackupPayload,
} from './store/backup.js';
import {
  CONTACTS_KEY, normalizeContactsList, loadVaultContacts, saveVaultContacts,
  isLockEnabled, isVaultUnlocked, lockVault, setupLock, clearLock, verifyPin,
  isBiometricSupported, isBiometricEnabled, enableBiometricLock,
  unlockWithBiometric, disableBiometricLock,
} from './store/vault.js';
import { confirmModal, promptModal, infoModal } from './ui/modal.js';
import { computeAppIntegrity } from './ui/integrity.js';
import { t, getLang, setLang, applyI18n, onLangChange } from './ui/i18n.js';

// Frame-busting difensivo nel caso l'host non applichi X-Frame-Options / frame-ancestors
if (window.top !== window.self) {
  try { window.top.location = window.self.location; } catch { /* cross-origin */ }
  document.documentElement.textContent = '';
  throw new Error('embedding in frame non consentito');
}

/* ---------- helpers DOM ---------- */

const $ = (id) => document.getElementById(id);

function isIosDevice() {
  return /iphone|ipad|ipod/i.test(navigator.userAgent || '')
    || (navigator.platform === 'MacIntel' && (navigator.maxTouchPoints || 0) > 1);
}

async function copyTextToClipboard(text) {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch { /* fallback per gesture iOS/Safari */ }
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.setSelectionRange(0, text.length);
    const ok = document.execCommand?.('copy') === true;
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

let lastViewportHeight = 0;

function syncChatViewport() {
  const vv = window.visualViewport;
  const h = vv ? Math.round(vv.height) : window.innerHeight;
  const top = vv ? Math.round(vv.offsetTop) : 0;
  for (const id of ['screen-chat', 'screen-history']) {
    const el = $(id);
    if (!el) continue;
    if (!el.classList.contains('active')) {
      el.style.height = '';
      el.style.top = '';
      continue;
    }
    if (vv) {
      el.style.height = h + 'px';
      el.style.top = top + 'px';
    }
  }
  if ($('screen-chat')?.classList.contains('active') && lastViewportHeight && h < lastViewportHeight - 40) {
    const log = $('chat-log');
    if (log) log.scrollTop = log.scrollHeight;
  }
  lastViewportHeight = h;
  window.scrollTo(0, 0);
}

if (window.visualViewport) {
  window.visualViewport.addEventListener('resize', syncChatViewport);
  window.visualViewport.addEventListener('scroll', syncChatViewport);
}
$('input-message')?.addEventListener('blur', () => { setTimeout(syncChatViewport, 60); });

function showScreen(id) {
  closeContactSheet();
  closeMsgSheet();
  closeQrZoom();
  if (id !== 'screen-chat') clearComposeRef();
  if (id === 'screen-home') renderHome();
  if (document.activeElement && document.activeElement !== document.body) {
    try { document.activeElement.blur?.(); } catch {}
  }
  document.querySelectorAll('.screen').forEach((s) => s.classList.remove('active'));
  $(id).classList.add('active');
  window.scrollTo(0, 0);
  syncChatViewport();
  // privacy: una fotocamera vive SOLO sulla sua schermata (prima restava
  // accesa tornando indietro da "Unisciti" con la freccia)
  if (id !== 'screen-join') stopCamera($('camera-preview'));
  if (id !== 'screen-host') stopCamera($('host-camera'));
  if (id !== 'screen-history') {
    clearLogElements($('history-log'));
    activeHistoryContact = null;
  }
  syncBackGuard(id);
}

/* ---------- tasto/gesto "indietro" di sistema (Android, browser) ---------- */

const ROOT_SCREENS = new Set(['screen-home', 'screen-onboarding', 'screen-lock']);
let backArmed = false;
let skipPop = 0;
let backModalOpen = false;

try { history.replaceState({ uc: 'base' }, ''); } catch { /* ambiente senza History API */ }

function syncBackGuard(id) {
  try {
    if (!ROOT_SCREENS.has(id) && !backArmed) {
      history.pushState({ uc: 'app' }, '');
      backArmed = true;
    } else if (ROOT_SCREENS.has(id) && backArmed) {
      backArmed = false;
      skipPop++;
      history.back();
    }
  } catch { /* History API non disponibile */ }
}

/** Azione "indietro" della schermata attiva. false = siamo alla radice. */
async function handleSystemBack() {
  if (!$('menu-sheet').hidden) { closeMenu(); return true; }
  if (!$('msg-sheet').hidden) { closeMsgSheet(); return true; }
  if (!$('qr-zoom').hidden) { closeQrZoom(); return true; }
  const active = document.querySelector('.screen.active');
  if (!active || ROOT_SCREENS.has(active.id)) return false;
  if (active.id === 'screen-chat') {
    const viva = activeConn?.channel && !activeConn.gone && activeConn.channel.readyState === 'open';
    if (viva && !(await confirmModal(t('chat.closeConfirm'), { danger: true }))) return true;
    $('btn-chat-back').click();
    return true;
  }
  const inAttesa = (active.id === 'screen-host' && activeConn?.pending && !activeConn.session)
    || (active.id === 'screen-call' && callTransport);
  if (inAttesa && !(await confirmModal(t('back.pendingCancel'), { danger: true }))) return true;
  if (active.id === 'screen-call') { $('btn-call-back').click(); return true; }
  const btn = active.querySelector('.btn-back');
  if (btn) btn.click(); else showScreen('screen-home');
  return true;
}

window.addEventListener('popstate', async () => {
  if (skipPop > 0) { skipPop--; return; }
  if (backModalOpen) return;
  backArmed = false;
  backModalOpen = true;
  try {
    await handleSystemBack();
  } finally {
    backModalOpen = false;
  }
  const active = document.querySelector('.screen.active');
  if (active && !ROOT_SCREENS.has(active.id)) syncBackGuard(active.id);
});

/** Testo di errore mai vuoto (alcune eccezioni del browser non hanno message). */
function errMsg(err) {
  return (err && (err.message || err.name)) || t('err.unknown');
}

function toast(msg, ms = 2600) {
  const el = $('toast');
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toast.t);
  toast.t = setTimeout(() => { el.hidden = true; }, ms);
}

function setStatus(el, text) { el.textContent = text; }

/* ---------- stato ---------- */

let identity = null;
let activeConn = null;   // { pc, channel, session, peerAlias, peerFingerprint, peerEcdhPubHex }
let callTransport = null; // trasporto di rendezvous attivo (per annullare la chiamata)
let callKick = null;      // ripubblicazione immediata al ritorno in primo piano
let accepting = false;   // guardia: un solo acceptInvite alla volta
let ringListener = null;   // ascolto delle chiamate dei contatti salvati
let ringTransport = null;  // trasporto dedicato allo squillo (separato dalle chiamate)
let ringWatchdog = null;   // controllo periodico: l'ascolto non deve morire in silenzio
let ringSeq = 0;           // generazione avvio ring (evita race condition)
let ringStarting = false;
let contactsCache = [];    // cache in memoria per vault cifrato/sync
let chatTtlSec = 0;        // 0 = messaggi permanenti fino a chiusura; >0 = effimeri
const incomingFiles = new Map();
let pendingAttachment = null;  // { prep, previewUrl } in attesa di invio manuale
let pendingRingContact = null; // contatto che ha squillato e attende risposta
let activeHistoryContact = null; // contatto aperto in #screen-history
let contactsRenderSeq = 0;     // evita race nell'aggiornamento asincrono dei pulsanti cronologia
let inviteReturnTransport = null; // canale effimero di ritorno risposta E2E (1-codice)
let inviteReturnTimers = [];
let sessionHistoryBuf = [];    // buffer RAM della chat corrente: salvato su disco solo se si salva il contatto
let swReg = null;
const answerWatch = new AnswerWatch();   // chi risponde a una mia chiamata non "mi sta chiamando"
let installEvent = null;       // prompt di installazione PWA (Chromium)
let waitCountdown = null;      // conto alla rovescia dell attesa in corso
let flowSeq = 0;               // tentativo di collegamento corrente: i vecchi non toccano lo stato
let bannerTimer = null;        // il banner "ti sta chiamando" non resta per sempre
const ringIgnoredUntil = new Map(); // fingerprint -> ms: "Ignora" zittisce quel contatto per un po'

const CALL_TIMEOUT_MS = 600000; // 10 minuti di attesa per "Collega" sui contatti salvati
const BANNER_MS = 75000;        // lo squillo si rinnova ogni 60 s: oltre, il chiamante ha smesso
const IGNORE_MS = 5 * 60000;    // dopo "Ignora" niente banner da quel contatto per 5 minuti

/* ---------- impostazioni persistenti ---------- */

const STUN_KEY = 'urielchat-stun-v1';
const RELAY_ONLY_KEY = 'urielchat-relay-only-v1';
const TOR_MODE_KEY = 'urielchat-tor-mode-v1';
const AUTO_LOCK_KEY = 'urielchat-autolock-v1';
const RINGTONE_KEY = 'urielchat-ringtone-v1';
const CONTACTS_SORT_KEY = 'urielchat-contacts-sort-v1';
const HOME_VIEW_KEY = 'urielchat-home-view-v1';   // 'classic' | 'chat'; assente = mai scelto
const ICE_KEY = 'urielchat-ice-v1';
const TRANSPORT_KEY = 'urielchat-transport-v1';
const DEFAULT_PUSH_URL = 'https://wake.urielsec.com';
const DEFAULT_WSS_CHAT_URL = DEFAULT_PUSH_URL;
const DEFAULT_PUSH_VAPID = 'BFwT0Gmymv-ZDSWlxUTb3hO35Ls_7w5qHdXCKsqBTL7L4NkRxuSYVLIintc4rrkwY6HqklaX92UxfxpYerjrvPc';
function useStun() { return $('toggle-stun').checked; }
function useRelayOnly() { return Boolean($('toggle-relay-only')?.checked); }
function useTorMode() { return Boolean($('toggle-tor-mode')?.checked) || !isWebRtcAvailable(); }
function createWssChatTransport() {
  const custom = getRelayUrl();
  return createRendezvousTransport(custom || DEFAULT_WSS_CHAT_URL, { mode: 'node-ws' });
}
function createEffectiveRendezvousTransport({ forceWss = false } = {}) {
  const custom = getRelayUrl();
  const mode = getTransportMode();
  if (custom) return createRendezvousTransport(custom, { mode });
  if (mode === 'nostr') return createRendezvousTransport('', { mode: 'nostr' });
  if (forceWss || useTorMode()) return createRendezvousTransport(DEFAULT_WSS_CHAT_URL, { mode: 'node-ws' });
  return createRendezvousTransport('', { mode });
}
try { $('toggle-stun').checked = localStorage.getItem(STUN_KEY) !== '0'; } catch { /* storage bloccato */ }
$('toggle-stun').addEventListener('change', () => {
  try { localStorage.setItem(STUN_KEY, $('toggle-stun').checked ? '1' : '0'); } catch { /* storage bloccato */ }
});
if ($('toggle-relay-only')) {
  try { $('toggle-relay-only').checked = localStorage.getItem(RELAY_ONLY_KEY) === '1'; } catch {}
  $('toggle-relay-only').addEventListener('change', () => {
    const on = $('toggle-relay-only').checked;
    if (on && !$('toggle-stun').checked) {
      $('toggle-stun').checked = true;
      try { localStorage.setItem(STUN_KEY, '1'); } catch {}
    }
    try { localStorage.setItem(RELAY_ONLY_KEY, on ? '1' : '0'); } catch {}
  });
}
if ($('toggle-tor-mode')) {
  const noRtc = !isWebRtcAvailable();
  if (noRtc) {
    $('toggle-tor-mode').checked = true;
    $('toggle-tor-mode').disabled = true;
  } else {
    try { $('toggle-tor-mode').checked = localStorage.getItem(TOR_MODE_KEY) === '1'; } catch {}
  }
  if ($('tor-mode-auto')) $('tor-mode-auto').hidden = !noRtc;
  $('toggle-tor-mode').addEventListener('change', () => {
    if (!isWebRtcAvailable()) {
      $('toggle-tor-mode').checked = true;
      return;
    }
    try { localStorage.setItem(TOR_MODE_KEY, $('toggle-tor-mode').checked ? '1' : '0'); } catch {}
    probeRelay($('input-relay-url')?.value.trim() || '');
    restartRinging();
  });
}

function ringtoneEnabled() {
  try { return localStorage.getItem(RINGTONE_KEY) !== '0'; } catch { return true; }
}
if ($('toggle-ringtone')) {
  $('toggle-ringtone').checked = ringtoneEnabled();
  $('toggle-ringtone').addEventListener('change', () => {
    const on = $('toggle-ringtone').checked;
    try { localStorage.setItem(RINGTONE_KEY, on ? '1' : '0'); } catch {}
    toast(t(on ? 'settings.ringtoneOn' : 'settings.ringtoneOff'));
  });
}
if ($('toggle-history')) {
  $('toggle-history').checked = isHistoryEnabled();
  $('toggle-history').addEventListener('change', () => {
    const on = $('toggle-history').checked;
    setHistoryEnabled(on);
    toast(t(on ? 'settings.historyOn' : 'settings.historyOff'));
  });
}

function getTransportMode() {
  try {
    const m = localStorage.getItem(TRANSPORT_KEY);
    return m === 'nostr' || m === 'node-ws' ? m : 'mqtt';
  } catch { return 'mqtt'; }
}

function getCustomIceServers() {
  try {
    const raw = (localStorage.getItem(ICE_KEY) || '').trim();
    if (!raw) return null;
    if (raw.startsWith('[')) {
      const arr = JSON.parse(raw);
      return Array.isArray(arr) && arr.length ? arr : null;
    }
    const urls = raw.split(/[\s,]+/).filter((u) => /^(stuns?|turns?):/i.test(u));
    return urls.length ? [{ urls }] : null;
  } catch { return null; }
}

/* ---------- errori sempre visibili ---------- */

window.addEventListener('error', (e) => {
  toast(t('err.generic', { err: e.message || t('err.unknown') }), 5000);
});
window.addEventListener('unhandledrejection', (e) => {
  toast(t('err.generic', { err: e.reason?.message || String(e.reason || t('err.unknown')) }), 5000);
});

/* ---------- onboarding ---------- */

/** Si risolve quando l'avvio ha finito di cercare un profilo già salvato. */
let markIdentityChecked;
const identityChecked = new Promise((r) => { markIdentityChecked = r; });

$('form-onboarding').addEventListener('submit', async (e) => {
  e.preventDefault();
  let alias;
  try {
    alias = sanitizeAlias($('input-alias').value);
  } catch (err) {
    toast(errMsg(err) === 'alias non valido' ? t('onb.errInvalid') : errMsg(err));
    return;
  }
  try {
    // creare un'identità sovrascrive quella salvata: prima va cercata
    await identityChecked;
    if (identity) return;
    identity = await createIdentity(alias);
    if ((typeof navigator !== 'undefined' && navigator.webdriver) || pendingDeepLinkInvite) {
      await enterHome();
    } else {
      startOnboardingWizard();
    }
  } catch (err) {
    toast(t('onb.errFail', { err: errMsg(err) }), 6000);
  }
});

let wizPinValue = '';

function setWizardStep(stepName) {
  const steps = ['tour', 'pin', 'bio', 'notif'];
  for (const s of steps) {
    const el = $('wiz-step-' + s);
    if (el) el.hidden = (s !== stepName);
  }
  const activeDot = stepName === 'tour' ? 1 : (stepName === 'pin' || stepName === 'bio') ? 2 : 3;
  for (let i = 1; i <= 3; i++) {
    $('wiz-dot-' + i)?.classList.toggle('active', i === activeDot);
  }
}

function startOnboardingWizard() {
  wizPinValue = '';
  if ($('input-wiz-pin')) $('input-wiz-pin').value = '';
  if ($('input-wiz-pin2')) $('input-wiz-pin2').value = '';
  if ($('wiz-pin-err')) $('wiz-pin-err').textContent = '';
  setWizardStep('tour');
  showScreen('screen-welcome');
}

async function goToWizardNotifOrHome() {
  if ('Notification' in window && Notification.permission === 'default') {
    setWizardStep('notif');
  } else {
    try { localStorage.setItem('urielchat_notif_asked_v1', '1'); } catch {}
    await enterHome();
  }
}

$('btn-wiz-skip-all').addEventListener('click', async () => {
  wizPinValue = '';
  await enterHome();
});
$('btn-wiz-tour-next').addEventListener('click', () => { setWizardStep('pin'); });
$('btn-wiz-pin-skip').addEventListener('click', () => { goToWizardNotifOrHome(); });

$('form-wiz-pin').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pin = $('input-wiz-pin').value.trim();
  const pin2 = $('input-wiz-pin2').value.trim();
  const errEl = $('wiz-pin-err');
  if (pin.length < 4) { errEl.textContent = t('wiz.pinShort'); return; }
  if (pin !== pin2) { errEl.textContent = t('wiz.pinMismatch'); return; }
  errEl.textContent = '';
  try {
    await setupLock({ pin, duressPin: '' });
    contactsCache = await loadVaultContacts();
    refreshLockUI();
    toast(t('lock.pinOk'));
    $('input-wiz-pin').value = '';
    $('input-wiz-pin2').value = '';
    if (isBiometricSupported()) {
      wizPinValue = pin;   // serve solo al passo biometrico
      setWizardStep('bio');
    } else await goToWizardNotifOrHome();
  } catch (err) {
    errEl.textContent = t('lock.pinErr', { err: errMsg(err) });
  }
});

$('btn-wiz-bio-enable').addEventListener('click', async () => {
  if (!wizPinValue) { await goToWizardNotifOrHome(); return; }
  try {
    await enableBiometricLock({ pin: wizPinValue, alias: identity?.alias || 'UrielChat' });
    refreshLockUI();
    toast(t('lock.bioOkToast'));
  } catch (err) {
    toast(t('lock.bioErrToast', { err: errMsg(err) }), 6000);
  } finally {
    wizPinValue = '';
    await goToWizardNotifOrHome();
  }
});
$('btn-wiz-bio-skip').addEventListener('click', async () => {
  wizPinValue = '';
  await goToWizardNotifOrHome();
});

$('btn-wiz-notif-enable').addEventListener('click', async () => {
  try { localStorage.setItem('urielchat_notif_asked_v1', '1'); } catch {}
  try {
    const perm = await Notification.requestPermission();
    if (perm === 'granted') toast(t('notif.firstEnabled'), 6000);
  } catch { /* negato */ }
  await enterHome();
});
$('btn-wiz-notif-skip').addEventListener('click', async () => {
  try { localStorage.setItem('urielchat_notif_asked_v1', '1'); } catch {}
  await enterHome();
});

async function enterHome() {
  lastActivityAt = Date.now();
  hiddenAt = 0;
  $('home-alias').textContent = identity.alias;
  $('home-identity').textContent = t('home.fpLabel', { fp: formatFingerprint(identity.fingerprint) });
  contactsCache = await loadVaultContacts();
  hydrateOutbox();
  showScreen('screen-home');
  startRinging().catch(() => { /* niente rete: le chiamate QR funzionano comunque */ });
  if (consumePendingDeepLinkInvite()) return;
  if (!maybePromptFirstNotifications()) maybeAskHomeView();
}

let pendingDeepLinkInvite = null;

function buildInviteShareUrl(code) {
  const origin = (location.origin && location.origin !== 'null')
    ? location.origin : 'https://urielchat.urielsec.com';
  return origin + '/invite#join=' + encodeURIComponent(code);
}

function captureDeepLinkFromHash() {
  const rawHash = String(window.location.hash || '');
  if (!rawHash.startsWith('#join=')) return null;
  let decoded = '';
  try { decoded = decodeURIComponent(rawHash.slice(6)); } catch { decoded = rawHash.slice(6); }
  const code = extractCode(decoded, INVITE_PREFIX);
  try { history.replaceState(null, '', window.location.pathname + window.location.search); } catch {}
  if (code) pendingDeepLinkInvite = code;
  return code;
}

function consumePendingDeepLinkInvite() {
  if (!pendingDeepLinkInvite || !identity || !isVaultUnlocked()) return false;
  const code = pendingDeepLinkInvite;
  pendingDeepLinkInvite = null;
  confirmDeepLinkInvite(code).catch((err) => toast(t('join.failed', { err: errMsg(err) }), 6000));
  return true;
}

/**
 * Un link può aprirlo chiunque (anche un sito che reindirizza qui): rispondere
 * all'invito rivela alias, chiave e IP, quindi serve SEMPRE un sì esplicito.
 * Prima della conferma l'invito si legge solo in locale: nessuna rete.
 */
async function confirmDeepLinkInvite(code) {
  const inv = await decodePayload(code);
  const fp = await fingerprintOf(inv.pk, inv.ecdhPub);
  if (!(await verifyInviteSignature(inv))) throw new Error('firma o scadenza invito non valida');
  const known = loadContacts().find((c) => c.fingerprint === fp);
  const ok = await confirmModal(
    known ? t('deeplink.bodyKnown', { alias: known.alias }) : t('deeplink.body', { alias: inv.alias }),
    { title: t('deeplink.title'), okText: t('deeplink.ok'), cancelText: t('deeplink.no') },
  );
  if (!ok) return;
  if (!isVaultUnlocked()) {   // app bloccata nel frattempo: si richiede dopo lo sblocco
    pendingDeepLinkInvite = pendingDeepLinkInvite || code;
    return;
  }
  if (activeConn?.session && !activeConn.gone) return;
  showScreen('screen-join');
  $('tab-paste')?.click();
  if ($('input-invite')) $('input-invite').value = code;
  await acceptInvite(code);
}

captureDeepLinkFromHash();
window.addEventListener('hashchange', () => {
  if (captureDeepLinkFromHash() && identity && isVaultUnlocked() && !activeConn?.session) {
    consumePendingDeepLinkInvite();
  }
});

function maybePromptFirstNotifications() {
  if (typeof navigator !== 'undefined' && navigator.webdriver) return false;
  if (!('Notification' in window) || Notification.permission !== 'default') return false;
  const ASKED_KEY = 'urielchat_notif_asked_v1';
  try {
    if (localStorage.getItem(ASKED_KEY)) return false;
    localStorage.setItem(ASKED_KEY, '1');
  } catch { return false; }
  setTimeout(async () => {
    if ($('screen-home')?.classList.contains('active') !== true) return;
    if (Notification.permission !== 'default') return;
    const ok = await confirmModal(t('notif.firstBody'), {
      title: t('notif.firstTitle'),
      okText: t('notif.firstOk'),
      cancelText: t('notif.firstLater'),
    });
    if (!ok) return;
    try {
      const perm = await Notification.requestPermission();
      if (perm === 'granted') toast(t('notif.firstEnabled'), 6000);
    } catch { /* negato */ }
  }, 450);
  return true;
}

/* ---------- modalità QR: host ---------- */

function setHostLoading(loading, text = '') {
  if ($('qr-loading')) $('qr-loading').hidden = !loading;
  if (text && $('qr-loading-text')) $('qr-loading-text').textContent = text;
  if ($('btn-copy-link')) $('btn-copy-link').disabled = loading;
  if ($('btn-share-invite')) $('btn-share-invite').disabled = loading;
  if ($('btn-copy-invite')) $('btn-copy-invite').disabled = loading;
  if ($('btn-host-refresh')) $('btn-host-refresh').disabled = loading;
}
$('btn-host-refresh').addEventListener('click', () => {
  if ($('btn-host-refresh').disabled) return;
  $('btn-host').click();
});
/** Con il menu di condivisione del telefono la via principale è quella, altrimenti la copia. */
if (navigator.share) {
  $('host-actions').classList.add('can-share');
  $('btn-share-invite').className = 'btn btn-primary';
  $('btn-copy-link').className = 'btn btn-ghost';
}
function setShareLabel(key) {
  $('btn-share-invite').dataset.i18n = key;
  $('btn-share-invite').textContent = t(key);
}

function closeQrZoom() { $('qr-zoom').hidden = true; }
$('btn-qr-zoom').addEventListener('click', () => {
  if (!$('qr-loading').hidden || !$('host-code-text').value) return;
  const src = $('qr-host');
  const big = $('qr-zoom-canvas');
  big.width = src.width;
  big.height = src.height;
  big.getContext('2d').drawImage(src, 0, 0);
  $('qr-zoom').hidden = false;
});
$('qr-zoom').addEventListener('click', closeQrZoom);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeQrZoom(); });

function setHostSpinner(on) {
  if ($('host-spinner')) $('host-spinner').hidden = !on;
}
function setJoinSpinner(on) {
  if ($('join-spinner')) $('join-spinner').hidden = !on;
}

let cachedTurnIce = null;

/**
 * Risolve i server ICE/TURN:
 * 1. ICE/TURN personalizzato nelle Impostazioni (priorità massima)
 * 2. Se STUN è spento -> null (solo LAN offline)
 * 3. Credenziali effimere TURN+STUN dal Worker (cache 30 min, timeout 2.5s)
 * 4. Fallback silenzioso a DEFAULT_STUN (null)
 *
 * Eccezione: con "Solo relay TURN" il ripiego su STUN rivelerebbe l'IP, quindi
 * senza un TURN utilizzabile ci si ferma con un errore chiaro.
 */
async function resolveIceServers() {
  const relayOnly = useRelayOnly();
  // chi nasconde l'IP non ha un ripiego: vale la pena aspettare di più
  const servers = await fetchIceServers(relayOnly ? 8000 : 2500);
  if (relayOnly && !hasTurnServer(servers)) throw new Error(t('err.relayNoTurn'));
  return servers;
}

async function fetchIceServers(timeoutMs) {
  const custom = getCustomIceServers();
  if (custom) return custom;
  if (!useStun()) return null;
  if (cachedTurnIce && Date.now() < cachedTurnIce.exp) return cachedTurnIce.iceServers;
  const cfg = loadPushConfig();
  const base = pushBase(cfg.url || DEFAULT_PUSH_URL);
  if (!base) return null;
  const ctrl = new AbortController();
  const to = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(base + '/turn/ice', { method: 'POST', signal: ctrl.signal });
    if (!res.ok) return null;
    const data = await res.json().catch(() => null);
    if (Array.isArray(data?.iceServers) && data.iceServers.length) {
      cachedTurnIce = { iceServers: data.iceServers, exp: Date.now() + 30 * 60 * 1000 };
      return data.iceServers;
    }
  } catch { /* fallback silenzioso a STUN */ }
  finally { clearTimeout(to); }
  return null;
}

$('btn-host').addEventListener('click', async () => {
  teardownConnection(); // chiude eventuale sessione precedente
  const attempt = ++flowSeq;
  showScreen('screen-host');
  // registrato PRIMA di ogni await: se l'utente esce mentre si prepara il
  // codice (fino a 6 s con STUN) la sessione non deve nascere orfana
  const stillHere = () => attempt === flowSeq && $('screen-host').classList.contains('active');
  onLeaveScreen('screen-host', () => {
    setHostLoading(false);
    setHostSpinner(false);
    if (attempt === flowSeq && !activeConn?.session) teardownConnection();
  });
  setHostLoading(true, t('host.prep'));
  if ($('btn-host-refresh')) $('btn-host-refresh').hidden = false;
  setHostSpinner(true);
  setStatus($('host-status'), t('host.prep'));
  $('host-answer').hidden = true;
  $('host-step-title').textContent = t('host.step1');
  $('host-step-text').textContent = t('host.step1Text');
  $('host-code-text').value = '';
  $('host-text-details').open = false;
  setShareLabel('host.shareLink');
  try {
    const torOn = useTorMode();
    const iceServers = torOn ? null : await resolveIceServers();
    const conn = await hostConnection(identity, {
      useStun: useStun(),
      iceServers,
      relayOnly: useRelayOnly(),
      wssOnly: torOn,
      wssTransportFactory: createWssChatTransport,
    });
    if (!stillHere()) { conn.cancel(); return; }
    activeConn = { pc: conn.pc, channel: conn.channel, pending: conn };

    $('host-code-text').value = conn.invite;
    drawQr($('qr-host'), conn.invite);
    setHostLoading(false);
    setHostSpinner(true);
    showWaitCountdown('host-status', conn.waitTimeoutMs, t('host.waitAnswer'), () => {
      setHostSpinner(false);
      $('btn-complete-answer').disabled = true;
      reportFailure(t('host.expired'));
    });
    watchIce(conn.pc, () => Boolean(activeConn?.session));

    const inviteUrl = buildInviteShareUrl(conn.invite);
    if ($('btn-copy-link')) {
      $('btn-copy-link').hidden = false;
      $('btn-copy-link').onclick = async () => {
        if (await copyTextToClipboard(inviteUrl)) toast(t('host.linkCopied'));
        else toast(t('host.copyFail'));
      };
    }
    $('btn-copy-invite').onclick = async () => {
      if (await copyTextToClipboard(conn.invite)) toast(t('host.copied'));
      else toast(t('host.copyFail'));
    };
    $('btn-share-invite').onclick = async () => {
      if (navigator.share) {
        try {
          await navigator.share({ title: t('host.shareTitle'), url: inviteUrl });
        } catch { /* condivisione annullata */ }
      } else if (await copyTextToClipboard(inviteUrl)) {
        toast(t('host.linkCopied'));
      } else {
        toast(t('host.shareUnsupported'));
      }
    };

    startHostAnswerCapture(conn, stillHere);
  } catch (err) {
    if (attempt === flowSeq) {
      setHostLoading(false);
      setHostSpinner(false);
      setStatus($('host-status'), t('err.hostWait', { err: errMsg(err) }));
    }
  }
});


/* --- host: cattura la risposta del contatto e completa l'handshake --- */

async function deriveInviteRoomId(inviteCode) {
  const hash = await sha256(enc.encode('uc3-ans:' + String(inviteCode || '').trim()));
  return toHex(hash).slice(0, 32);
}

function closeInviteReturnTransport() {
  for (const id of inviteReturnTimers) clearTimeout(id);
  inviteReturnTimers = [];
  if (inviteReturnTransport) {
    try { inviteReturnTransport.close(); } catch { /* già chiuso */ }
    inviteReturnTransport = null;
  }
}

async function listenAutoAnswer(conn, stillWaiting, onAnswer) {
  if (!useStun() && !getRelayUrl() && !conn.wssOnly) return;
  try {
    const roomId = await deriveInviteRoomId(conn.invite);
    if (!stillWaiting()) return;
    const transport = createEffectiveRendezvousTransport({ forceWss: Boolean(conn.wssOnly) });
    closeInviteReturnTransport();
    inviteReturnTransport = transport;
    const seen = new Set();
    await transport.ready();
    if (!stillWaiting() || inviteReturnTransport !== transport) {
      try { transport.close(); } catch {}
      return;
    }
    const unsub = await transport.subscribe(roomId, async (raw) => {
      if (!stillWaiting() || inviteReturnTransport !== transport) return;
      try {
        const opened = await openEnvelope(identity, roomId, raw, { seen });
        if (opened?.code && extractCode(opened.code, ANSWER_PREFIX)) {
          setStatus($('host-status'), t('host.autoAnswerGot'));
          onAnswer(opened.code);
        }
      } catch { /* busta estranea o replay */ }
    });
    if (!stillWaiting() || inviteReturnTransport !== transport) {
      try { unsub?.(); } catch {}
      try { transport.close(); } catch {}
    }
  } catch { /* best-effort: resta disponibile QR/incolla manuale */ }
}

async function publishAutoAnswer(inviteCode, answerInvite, peerEcdhPubHex, stillWaiting, { preferWss = false } = {}) {
  if (!peerEcdhPubHex || !answerInvite) return;
  if (!useStun() && !getRelayUrl() && !preferWss) return;
  try {
    const roomId = await deriveInviteRoomId(inviteCode);
    if (!stillWaiting()) return;
    const transport = createEffectiveRendezvousTransport({ forceWss: Boolean(preferWss) });
    closeInviteReturnTransport();
    inviteReturnTransport = transport;
    await transport.ready();
    if (!stillWaiting() || inviteReturnTransport !== transport) {
      try { transport.close(); } catch {}
      return;
    }
    const pushOnce = async () => {
      if (!stillWaiting() || inviteReturnTransport !== transport) return false;
      const env = await sealEnvelope(peerEcdhPubHex, roomId, answerInvite);
      await transport.publish(roomId, env);
      return true;
    };
    if (await pushOnce()) {
      setStatus($('host-status'), t('join.autoSent'));
      for (const delay of [3000, 8000]) {
        const tid = setTimeout(() => { pushOnce().catch(() => {}); }, delay);
        inviteReturnTimers.push(tid);
      }
    }
  } catch { /* best-effort: resta disponibile QR/Condividi manuale */ }
}

async function startHostAnswerCapture(conn, stillHere) {
  $('host-answer').hidden = false;
  $('btn-complete-answer').disabled = false;
  $('input-answer').value = '';

  let finished = false;   // true solo su successo: ferma scanner e fotocamera
  let inFlight = false;   // evita doppi complete() concorrenti
  const tryComplete = async (payload) => {
    if (finished || inFlight) return;
    const answer = extractCode(payload, ANSWER_PREFIX);
    if (!answer) return;
    inFlight = true;
    stopWaitCountdown();   // da qui in poi lo stato dice cosa succede davvero
    setStatus($('host-status'), t('host.answerGot'));
    try {
      const ready = await conn.complete(answer);
      finished = true;
      closeInviteReturnTransport();
      stopCamera($('host-camera'));
      finishConnection(ready);
    } catch (err) {
      setStatus($('host-status'), t('host.answerRejected', { err: errMsg(err) }));
      toast(t('host.answerRejected', { err: errMsg(err) }), 6000);
    } finally {
      inFlight = false;
    }
  };

  // Canale effimero automatico in parallelo (popola il campo risposta e completa da solo)
  listenAutoAnswer(conn, () => !finished && stillHere(), (code) => {
    if ($('input-answer')) $('input-answer').value = code;
    tryComplete(code);
  });

  // "Completa" (incolla) funziona SUBITO.
  $('btn-complete-answer').onclick = async () => {
    await tryComplete($('input-answer').value.trim());
  };

  let stopScan = null;
  const camDetails = $('host-camera-details');
  const stopHostScanner = () => {
    if (stopScan) { stopScan(); stopScan = null; }
    stopCamera($('host-camera'));
  };
  const startHostScanner = async () => {
    if (finished || !stillHere() || stopScan) return;
    await openCamera($('host-camera'), $('host-camera-error'), () => !finished && stillHere() && (!camDetails || camDetails.open));
    if (!stillHere() || finished || (camDetails && !camDetails.open)) return;
    stopScan = startScanLoop(
      $('host-camera'),
      (text) => { tryComplete(text); },
      () => !finished && stillHere() && (!camDetails || camDetails.open),
    );
  };
  onLeaveScreen('screen-host', stopHostScanner);

  const offlineOnly = !useStun() && !getRelayUrl() && !conn.wssOnly;
  if (camDetails) {
    camDetails.open = offlineOnly;
    camDetails.ontoggle = () => {
      if (camDetails.open) startHostScanner();
      else stopHostScanner();
    };
  }
  if (offlineOnly) await startHostScanner();
}

/* ---------- fotocamera e stato visibile ---------- */

const openStreams = new Set();

/**
 * Apre la fotocamera su un <video>.
 * BUG CORRETTO: senza video.play() atteso, iOS/Safari (e alcuni Android)
 * lasciano il video NERO anche con i permessi concessi. Qui il play() è
 * sempre atteso e ogni esito negativo viene SPIEGATO all'utente, con la
 * via d'uscita "incolla il codice" sempre disponibile.
 */
async function openCamera(video, errorEl, stillWanted = () => true) {
  const fail = (msg) => {
    if (errorEl) { errorEl.hidden = false; errorEl.textContent = msg; }
    return false;
  };
  if (!navigator.mediaDevices?.getUserMedia) {
    return fail(t('cam.unavailable'));
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: { ideal: 'environment' }, width: { ideal: 1280 } },
      audio: false,
    });
    if (!stillWanted()) {   // l'utente è già uscito: niente fotocamera accesa di nascosto
      stream.getTracks().forEach((t) => t.stop());
      return false;
    }
    openStreams.add(stream);
    video.srcObject = stream;
    const ok = await ensureVideoPlaying(video);
    if (!ok) return fail(t('cam.noFrames'));
    if (!canScanQr()) return fail(t('cam.noQr'));
    if (errorEl) errorEl.hidden = true;
    return true;
  } catch (err) {
    return fail(t('cam.denied', { name: err.name || t('err.unknown') }));
  }
}

/** Spegne una fotocamera (privacy: nessun frame catturato fuori schermata). */
function stopCamera(video) {
  const stream = video?.srcObject;
  if (stream?.getTracks) {
    stream.getTracks().forEach((t) => t.stop());
    openStreams.delete(stream);
  }
  if (video) video.srcObject = null;
}

/** Spegne TUTTE le fotocamere aperte (chiusura chat, wipe, annullamento). */
function stopAllCameras() {
  for (const stream of openStreams) stream.getTracks().forEach((t) => t.stop());
  openStreams.clear();
  for (const id of ['camera-preview', 'host-camera']) {
    const v = $(id);
    if (v) v.srcObject = null;
  }
}

/** Estrae un codice UC2 del tipo atteso dal testo grezzo (QR o incollato). */
function extractCode(raw, prefix) {
  let text = String(raw || '').trim();
  const idx = text.indexOf('#join=');
  if (idx !== -1) {
    const frag = text.slice(idx + 6).split(/[&\s]/)[0];
    try { text = decodeURIComponent(frag); } catch { text = frag; }
  }
  text = text.replace(/\s+/g, '');
  return text.startsWith(prefix) ? text : null;
}

/** elemento di stato della schermata ATTIVA (gli errori vanno dove si vedono) */
function visibleStatus() {
  if ($('screen-call').classList.contains('active')) return $('call-status');
  if ($('screen-join').classList.contains('active')) return $('join-status');
  return $('host-status');
}

/** Errore del flusso di collegamento: sempre visibile + toast. */
function reportFailure(message) {
  setStatus(visibleStatus(), '✗ ' + message);
  toast(message, 6000);
}

/**
 * Conto alla rovescia sull'elemento di stato.
 *
 * PERCHE: lo scambio manuale del codice richiede minuti (copiare, inviare,
 * incollare). Senza un indicatore l'utente crede che l'app si sia bloccata e
 * ricomincia da capo. Il contatore si ferma da solo allo scadere, quando la
 * chat si apre (finishConnection) o quando si annulla (teardownConnection).
 */
function showWaitCountdown(elId, totalMs, prefix, onExpire = null) {
  stopWaitCountdown();
  const el = $(elId);
  const label = prefix || t('host.waitDefault');
  const deadline = Date.now() + totalMs;
  let id = 0;
  const tick = () => {
    const left = Math.max(0, Math.round((deadline - Date.now()) / 1000));
    const m = Math.floor(left / 60);
    const s = String(left % 60).padStart(2, '0');
    setStatus(el, label + ' (' + m + ':' + s + ')');
    if (left <= 0 && id) {
      clearInterval(id); id = 0; waitCountdown = null;
      if (onExpire) onExpire();
    }
  };
  id = setInterval(tick, 1000);
  tick();
  waitCountdown = () => { if (id) clearInterval(id); id = 0; waitCountdown = null; };
}

function stopWaitCountdown() {
  if (waitCountdown) waitCountdown();
}

/**
 * Esegue `fn` quando si ABBANDONA la schermata indicata.
 * Serve a chiudere le PeerConnection lasciate in attesa: se restano aperte, lo
 * squillo dei contatti salvati viene ignorato (activeConn.pc esiste ancora) e
 * l'utente deve ricaricare la pagina per ricevere una nuova chiamata.
 */
function onLeaveScreen(screenId, fn) {
  const screen = $(screenId);
  if (!screen) return;
  const obs = new MutationObserver(() => {
    if (!screen.classList.contains('active')) { obs.disconnect(); fn(); }
  });
  obs.observe(screen, { attributes: true, attributeFilter: ['class'] });
}

/**
 * Rende VISIBILE l'avanzamento del collegamento ICE.
 * Bug storico: chi si collegava restava sulla schermata del codice senza alcun
 * feedback. Qui ogni cambio di stato ICE finisce sull'elemento di stato della
 * schermata attualmente visibile, così si capisce se sta andando o è bloccato.
 */
function watchIce(pc, done) {
  if (!pc) return () => {};
  const keys = {
    checking: 'ice.checking',
    connected: 'ice.open',
    completed: 'ice.open',
    disconnected: 'ice.disconnected',
    failed: 'ice.failed',
    closed: 'ice.closed',
  };
  const onChange = () => {
    if (done()) return;
    const key = keys[pc.iceConnectionState];
    if (key) { stopWaitCountdown(); setStatus(visibleStatus(), t(key)); }
  };
  pc.addEventListener('iceconnectionstatechange', onChange);
  return () => pc.removeEventListener('iceconnectionstatechange', onChange);
}

/* ---------- modalità QR: join ---------- */

$('btn-join').addEventListener('click', () => {
  teardownConnection(); // chiude eventuale sessione precedente
  setStatus($('join-status'), '');
  showScreen('screen-join');
  startJoinCamera();
});

$('tab-scan').addEventListener('click', () => switchTab('scan'));
$('tab-paste').addEventListener('click', () => switchTab('paste'));

function switchTab(which) {
  $('tab-scan').classList.toggle('active', which === 'scan');
  $('tab-paste').classList.toggle('active', which === 'paste');
  $('pane-scan').classList.toggle('active', which === 'scan');
  $('pane-paste').classList.toggle('active', which === 'paste');
}

async function startJoinCamera() {
  const ok = await openCamera($('camera-preview'), $('camera-error'),
    () => $('screen-join').classList.contains('active'));
  $('btn-camera-retry').hidden = ok;
  if (!ok) switchTab('paste');   // via d'uscita immediata: mai una schermata muta
}

$('btn-camera-retry').addEventListener('click', startJoinCamera);

/*
 * Scansione continua: UN solo loop per la vita della pagina, che non analizza
 * nulla se la scheda "Scansiona QR" non è attiva (privacy + batteria).
 * BarcodeDetector quando esiste, altrimenti jsQR vendored: iOS e Firefox
 * leggono davvero i QR invece di restare con lo schermo nero.
 */
startScanLoop(
  $('camera-preview'),
  (text) => {
    const code = extractCode(text, INVITE_PREFIX);   // solo inviti: UC2A è per l'host
    if (code) acceptInvite(code);
  },
  () => $('screen-join').classList.contains('active')
    && $('pane-scan').classList.contains('active'),
);

$('btn-accept-invite').addEventListener('click', async () => {
  const raw = $('input-invite').value.trim();
  const invite = extractCode(raw, INVITE_PREFIX) || raw;
  if (invite) await acceptInvite(invite);
});

/*
 * Chi si collega: legge l'invito UC2I., verifica l'identità, produce la
 * risposta UC2A. e la mostra come UN SOLO QR (riusando la schermata "Invita").
 *
 * BUG STORICO CORRETTO (telefono bloccato sul codice): qui sopravvivevano
 * `fragment()` e i prefissi UC1R del formato vecchio, quindi la funzione moriva
 * con ReferenceError PRIMA di cambiare schermata e l'errore finiva su
 * #join-status di una schermata già nascosta: silenzio totale per l'utente.
 * Ora nessun codice morto, errori su visibleStatus() + toast, e guardia
 * anti-doppio-avvio (il loop di scansione può leggere lo stesso QR due volte).
 */
async function acceptInvite(inviteText) {
  if (accepting) return;
  accepting = true;
  const attempt = ++flowSeq;
  setJoinSpinner(true);
  setStatus($('join-status'), t('join.verifying'));
  try {
    const torOn = useTorMode();
    const iceServers = torOn ? null : await resolveIceServers();
    const conn = await joinConnection(identity, inviteText, {
      useStun: useStun(),
      iceServers,
      relayOnly: useRelayOnly(),
      wssOnly: torOn,
      wssTransportFactory: createWssChatTransport,
    });
    if (attempt !== flowSeq || !$('screen-join').classList.contains('active')) {
      conn.cancel();
      return;
    }
    setJoinSpinner(false);
    activeConn = { pc: conn.pc, pending: conn };
    stopCamera($('camera-preview'));

    showScreen('screen-host');
    setHostLoading(false);
    setHostSpinner(true);
    $('host-step-title').textContent = t('join.sendRespTitle');
    $('host-step-text').textContent = t('join.sendRespText');
    $('host-answer').hidden = true;
    $('host-code-text').value = conn.answerInvite;
    $('host-text-details').open = true;   // senza rete la risposta va passata a mano
    setShareLabel('host.share');
    drawQr($('qr-host'), conn.answerInvite);
    showWaitCountdown('host-status', 20 * 60 * 1000, t('join.waitPaste'));
    watchIce(conn.pc, () => Boolean(activeConn?.session));
    onLeaveScreen('screen-host', () => {
      setHostSpinner(false);
      if (attempt === flowSeq && !activeConn?.session) teardownConnection();
    });
    accepting = false;
    publishAutoAnswer(
      inviteText,
      conn.answerInvite,
      conn.peerEcdhPubHex,
      () => attempt === flowSeq && !activeConn?.session,
      { preferWss: Boolean(conn.offerWssOnly) },
    );

    if ($('btn-copy-link')) $('btn-copy-link').hidden = true;
    if ($('btn-host-refresh')) $('btn-host-refresh').hidden = true;
    $('btn-copy-invite').onclick = async () => {
      if (await copyTextToClipboard(conn.answerInvite)) toast(t('host.respCopied'));
      else toast(t('host.copyFail'));
    };
    $('btn-share-invite').onclick = async () => {
      if (navigator.share) {
        try { await navigator.share({ title: t('host.shareRespTitle'), text: conn.answerInvite }); }
        catch { /* condivisione annullata */ }
      } else if (await copyTextToClipboard(conn.answerInvite)) {
        toast(t('host.shareRespFallback'));
      } else {
        toast(t('host.shareUnsupported'));
      }
    };

    const ready = await conn.waitReady();
    if (attempt !== flowSeq) return;
    setHostSpinner(false);
    closeInviteReturnTransport();
    finishConnection(ready);
  } catch (err) {
    if (attempt !== flowSeq) return;
    setJoinSpinner(false);
    setHostSpinner(false);
    reportFailure(err?.closed && isIosDevice() ? t('join.iosBgClosed') : t('join.failed', { err: errMsg(err) }));
    teardownConnection();
  } finally {
    if (attempt === flowSeq) {
      accepting = false;
      setJoinSpinner(false);
    }
  }
}
/* ---------- connessione stabilita ---------- */

/**
 * Apre la chat dopo l'handshake.
 * Se l'impronta negoziata è già tra i contatti salvati, il contatto è
 * riconosciuto automaticamente (scudo verde): nessuna verifica a voce.
 * Altrimenti è un contatto nuovo, da salvare dal menu ⋮ per richiamarlo senza QR.
 */
function finishConnection(ready) {
  const { session, channel, peerFingerprint, peerPubKey, peerEcdhPubHex } = ready;
  const known = loadContacts().find((c) => c.fingerprint === peerFingerprint);
  const peerAlias = known ? known.alias : ready.peerAlias;
  const peerPkHex = typeof peerPubKey === 'string' ? peerPubKey : (peerPubKey instanceof Uint8Array ? toHex(peerPubKey) : null);
  const shouldAutoVoice = Boolean(pendingAutoVoiceCallFp && pendingAutoVoiceCallFp === peerFingerprint);
  pendingAutoVoiceCallFp = null;
  const resumeInChat = $('screen-chat').classList.contains('active')
    && Boolean(activeConn?.calling)
    && activeConn?.peerFingerprint === peerFingerprint;
  ++flowSeq;
  accepting = false;
  chatTtlSec = 0;
  sessionHistoryBuf = [];
  incomingFiles.clear();
  editWaiters.clear();
  if (!resumeInChat) { clearComposeRef(); clearPendingAttachment(); ++chatOpenSeq; }   // stessa chat: ciò che è pronto resta
  if ($('menu-ttl')) $('menu-ttl').textContent = t('chat.ttlMenu', { val: t('menu.cancel') === 'Cancel' ? 'Off' : 'Off' });
  activeConn = {
    ...(activeConn || {}),
    pending: null,
    idle: false,
    fromList: false,
    calling: false,
    gone: false,
    pc: ready.pc !== undefined ? ready.pc : (activeConn?.pc ?? null),
    channel, session, peerAlias, peerFingerprint, peerPubKey: peerPkHex, peerEcdhPubHex,
  };

  if (callTransport) { callTransport.close(); callTransport = null; }
  callKick = null;
  answerWatch.connected(peerFingerprint);
  stopWaitCountdown();
  hideCallBanner();
  stopAllCameras();
  setHostLoading(false);
  setHostSpinner(false);
  setJoinSpinner(false);

  $('chat-peer-name').textContent = peerAlias;
  $('chat-warn').hidden = true;
  if (!resumeInChat) {
    chatSearch.close();
    clearLogElements($('chat-log'));
    showScreen('screen-chat');
    let historySlot = null;
    if (known) {
      historySlot = document.createElement('div');
      historySlot.className = 'history-slot';
      $('chat-log').appendChild(historySlot);
    }
    addSystemMsg(t('chat.opened', { alias: peerAlias }));

    if (known && historySlot) {
      loadContactHistory(peerFingerprint).then((entries) => {
        if (activeConn?.channel !== channel || !historySlot.isConnected) return;
        if (!entries.length) { historySlot.remove(); return; }
        for (const entry of entries) {
          renderHistoryEntry(entry, { container: historySlot, fp: peerFingerprint, scroll: false });
        }
        addSystemMsg('— ' + t('history.banner') + ' —', historySlot);
        $('chat-log').scrollTop = $('chat-log').scrollHeight;
      }).catch(() => { historySlot.remove(); });
    }
  } else {
    addSystemMsg(t('chat.opened', { alias: peerAlias }));
  }

  $('input-message').disabled = false;
  $('btn-send').disabled = false;
  $('btn-attach').disabled = false;
  if ($('btn-voice-call')) {
    const noVoice = Boolean(channel?.isWssOnly || !isWebRtcAvailable());
    $('btn-voice-call').disabled = false;
    $('btn-voice-call').setAttribute('aria-disabled', noVoice ? 'true' : 'false');
    $('btn-voice-call').title = noVoice ? t('vcall.noTor') : t('vcall.btn');
  }
  refreshChatContactButton();
  endVoiceCall(false);
  channel.addEventListener('message', onChannelMessage);
  channel.addEventListener('close', () => onPeerGone(channel));
  flushPendingOutbox(peerFingerprint);
  const pc = activeConn.pc;
  pc?.addEventListener?.('connectionstatechange', () => {
    if (activeConn?.channel !== channel) return;
    if (pc.connectionState === 'failed' || pc.connectionState === 'closed') onPeerGone(channel);
    else refreshChatHeaderStatus();
  });

  const shield = document.querySelector('.shield');
  const warn = $('chat-warn');
  shield.classList.remove('verified');

  if (known) {
    shield.classList.add('verified');
    setConnStatus('ok', connLabel());
    addSystemMsg(t('chat.recognized'));
    if (ready.peerAlias !== known.alias) {
      addSystemMsg(t('chat.aliasChanged', { now: ready.peerAlias, saved: known.alias }));
    }
    if (known.ecdhPub !== peerEcdhPubHex || (!known.pk && peerPkHex)) {
      saveContact({
        alias: known.alias, fingerprint: peerFingerprint,
        pk: peerPkHex, ecdhPub: peerEcdhPubHex,
      }, { quiet: true });
      addSystemMsg(t('chat.updatedCard'));
    }
    bumpContactUsage(peerFingerprint);
  } else {
    setConnStatus('ok', connLabel());
    warn.hidden = false;
    warn.textContent = t('chat.newWarn');
    addSystemMsg(t('chat.newSys'));
  }

  showSafetyNumber(peerFingerprint);
  refreshVerifyState();
  refreshChatOffer();
  if (session.isInitiator) startPqHandshake(session).catch(() => {});
  shareMyWakeCapability(peerFingerprint).catch(() => {});
  if (shouldAutoVoice && !channel?.isWssOnly && isWebRtcAvailable()) {
    setTimeout(() => {
      if (activeConn?.channel === channel && !activeConn.gone && !vcall) {
        startVoiceCall();
      }
    }, 250);
  }
}

function showSafetyNumber(peerFingerprint) {
  $('safety-number').textContent = '';
  safetyNumber(identity.fingerprint, peerFingerprint).then((sn) => {
    if (activeConn?.peerFingerprint === peerFingerprint) $('safety-number').textContent = sn;
  });
}

async function startPqHandshake(session) {
  if (!session || session.destroyed || session.pqState !== 'pending') return;
  if (activeConn?.session !== session) return;
  const { ek, dk } = mlKem768KeyGen();
  if (activeConn?.session !== session || session.destroyed) { dk.fill(0); return; }
  beginPqUpgrade(session, dk);
  await sendEncryptedPayload(JSON.stringify({ k: 'pq-init', alg: 'ML-KEM-768', ek: toB64(ek) }));
}

async function shareMyWakeCapability(peerFingerprint) {
  const cfg = loadPushConfig();
  if (!cfg.on || !cfg.url || activeConn?.peerFingerprint !== peerFingerprint) return;
  const known = loadContacts().find((c) => c.fingerprint === peerFingerprint);
  if (known?.wakeCapHash) return;
  let sub = null;
  try {
    const reg = navigator.serviceWorker
      ? await Promise.race([navigator.serviceWorker.ready, new Promise((r) => setTimeout(() => r(null), 2000))])
      : null;
    sub = await reg?.pushManager?.getSubscription?.();
  } catch { /* niente SW/push */ }
  if (!sub || activeConn?.peerFingerprint !== peerFingerprint) return;

  const subObj = sub.toJSON ? sub.toJSON() : sub;
  const info = await probePush(cfg.url).catch(() => ({}));
  const powBits = Number.isInteger(info.powBits) ? info.powBits : 0;
  const cap = await registerCapability({ url: cfg.url, adminSecret: cfg.adminSecret, subscription: subObj });
  if (activeConn?.peerFingerprint !== peerFingerprint) return;

  activeConn.myWakeCapHash = cap.hash;
  if (known) {
    saveContact({
      alias: known.alias,
      fingerprint: known.fingerprint,
      pk: known.pk,
      ecdhPub: known.ecdhPub,
      wakeCapHash: cap.hash,
    }, { quiet: true });
  }
  await sendEncryptedPayload(JSON.stringify({ k: 'wake', url: cap.wakeUrl, token: cap.token, powBits }));
}

/** Etichetta dello stato: "verificato" solo se il numero è stato confrontato davvero. */
function connLabel() {
  const pq = activeConn?.session?.pqState === 'active' ? ' · PQ' : '';
  const tr = activeConn?.channel?.isWssOnly ? ' · WSS' : '';
  const c = loadContacts().find((x) => x.fingerprint === activeConn?.peerFingerprint);
  if (c?.verified) return t('chat.labelVerified') + pq + tr;
  if (c) return t('chat.labelKnown') + pq + tr;
  return t('chat.labelAnon') + pq + tr;
}

function refreshVerifyState() {
  const c = loadContacts().find((x) => x.fingerprint === activeConn?.peerFingerprint);
  $('verify-state').textContent = c?.verified ? t('verify.done') : t('verify.pending');
}

function onPeerGone(channel) {
  if (!activeConn || activeConn.channel !== channel || activeConn.gone) return;
  activeConn.gone = true;
  activeConn.peerTyping = false;
  clearTimeout(peerTypingTimer);
  peerTypingTimer = null;
  stopLocalTyping(false);
  endVoiceCall(false);
  closeAttachMenu();
  touchContact(activeConn.peerFingerprint);
  const canQueueWhileAway = Boolean(activeConn.peerAway && !activeConn.explicitBye);
  const saved = callableContact(activeConn.peerFingerprint);
  if (!saved && !canQueueWhileAway) {   // altrimenti allegato e vocale si possono ancora mettere in attesa
    stopVoiceRecording(true);
    clearPendingAttachment();
  }
  if (saved) {
    // contatto salvato: la chat resta aperta e scrivere lo richiama
    addSystemMsg(t(canQueueWhileAway ? 'chat.peerAwayFrozen' : 'chat.peerGoneWrite'));
    try { channel.close(); } catch { /* già chiuso */ }
    resetChatToIdle(saved);
    restartRinging();
    return;
  }
  if (canQueueWhileAway) {
    setConnStatus('warn', t('chat.peerAway'));
    addSystemMsg(t('chat.peerAwayFrozen'));
  } else {
    setConnStatus('off', t('chat.disconnectedStatus'));
    addSystemMsg(t('chat.peerGone'));
  }
  $('input-message').disabled = !canQueueWhileAway;
  $('btn-send').disabled = !canQueueWhileAway;
  $('btn-attach').disabled = !canQueueWhileAway;
  if ($('btn-voice-call')) $('btn-voice-call').disabled = true;
  try { channel.close(); } catch { /* già chiuso */ }
  restartRinging();
}

function refreshChatContactButton() {
  const btn = $('btn-chat-contact');
  if (!btn) return;
  const known = Boolean(activeConn?.peerFingerprint
    && loadContacts().some((c) => c.fingerprint === activeConn.peerFingerprint));
  btn.classList.toggle('saved', known);
  if ($('ico-contact-add')) $('ico-contact-add').hidden = known;
  if ($('ico-contact-saved')) $('ico-contact-saved').hidden = !known;
  const lbl = known ? t('chat.contactSavedTitle') : t('menu.saveContact');
  btn.title = lbl;
  btn.setAttribute('aria-label', lbl);
}

$('btn-chat-contact').addEventListener('click', () => {
  if (!activeConn?.peerFingerprint) return;
  const known = loadContacts().some((c) => c.fingerprint === activeConn.peerFingerprint);
  if (known) {
    toast(t('chat.contactSavedTitle'), 2500);
  } else {
    $('menu-save-contact')?.click();
  }
});

function setConnStatus(kind, text) {
  const statusEl = $('chat-peer-status');
  const dot = statusEl.querySelector('.dot');
  dot.className = 'dot dot-' + (kind === 'ok' ? 'ok' : kind === 'warn' ? 'warn' : 'off');
  const label = statusEl.querySelector('span:not(.dot)');
  if (label) label.textContent = text;
  else if (statusEl.childNodes[1]) statusEl.childNodes[1].textContent = ' ' + text;
}

function refreshChatHeaderStatus() {
  if (!activeConn || activeConn.calling) return;
  if (activeConn.idle) {
    setConnStatus('off', t('chat.idleStatus'));
    return;
  }
  if (activeConn.gone) {
    if (activeConn.peerAway && !activeConn.explicitBye) setConnStatus('warn', t('chat.peerAway'));
    else setConnStatus('off', t('chat.disconnectedStatus'));
    return;
  }
  if (activeConn.pc?.connectionState === 'disconnected') {
    setConnStatus('warn', activeConn.peerAway ? t('chat.peerAway') : t('chat.unstable'));
    return;
  }
  if (activeConn.peerAway) {
    setConnStatus('warn', t('chat.peerAway'));
    return;
  }
  if (activeConn.peerTyping) {
    setConnStatus('ok', t('chat.typing'));
    return;
  }
  setConnStatus('ok', connLabel());
}

function addSystemMsg(text, container = $('chat-log')) {
  const div = document.createElement('div');
  div.className = 'msg system';
  div.textContent = text;
  container.appendChild(div);
  if (container === $('chat-log')) container.scrollTop = container.scrollHeight;
}

function removeChatElement(div) {
  try { div._revokeBlob?.(); } catch {}
  try { div.remove(); } catch {}
}

function clearLogElements(el) {
  if (!el) return;
  for (const node of [...el.children]) {
    if (node.classList?.contains('history-slot')) clearLogElements(node);
    removeChatElement(node);
  }
  el.textContent = '';
}

function isSavedContactFp(fp) {
  return Boolean(fp && loadContacts().some((c) => c.fingerprint === fp));
}

function persistChatEntry(fp, entry) {
  if (!fp || !entry?.id || !isHistoryEnabled()) return;
  if (!sessionHistoryBuf.some((item) => item.id === entry.id)) {
    sessionHistoryBuf.push(entry);
    if (sessionHistoryBuf.length > 200) sessionHistoryBuf.shift();
  }
  if (isSavedContactFp(fp)) {
    appendHistoryEntry(fp, entry).catch(() => {});
  }
}

function renderHistoryEntry(entry, { container, fp, historyOnly = false, scroll = false } = {}) {
  if (!entry || !container) return;
  const opts = { id: entry.id || null, ts: entry.ts || null, container, fp, historyOnly, scroll, re: entry.re || null, edited: Boolean(entry.ed) };
  if (entry.t === 'm' && typeof entry.text === 'string') {
    addChatMsg(entry.text, Boolean(entry.out), opts);
  } else if (entry.t === 'f' && typeof entry.b64 === 'string') {
    try {
      const bytes = fromB64(entry.b64);
      addFileMsg({ name: entry.name || 'file', mime: entry.mime || 'application/octet-stream', bytes }, Boolean(entry.out), opts);
    } catch { /* base64 corrotto */ }
  } else if (entry.t === 'l' && Number.isFinite(entry.lat) && Number.isFinite(entry.lon)) {
    addLocationMsg({ lat: entry.lat, lon: entry.lon, acc: entry.acc }, Boolean(entry.out), opts);
  }
}

const findMsg = (id, out, root = $('chat-log')) =>
  (id ? root.querySelector(`[data-msg-id="${id}"][data-msg-out="${out ? 1 : 0}"]`) : null);

/* ---------- citazioni ---------- */

function refLabel({ t: kind, s }) {
  if (kind === 'i') return '📷 ' + t('chat.attachPhoto');
  if (kind === 'a') return '🎤 ' + t('chat.attachVoice');
  if (kind === 'f') return '📎 ' + (s || t('chat.attachDoc'));
  if (kind === 'l') return '📍 ' + t('chat.attachLoc');
  if (kind === 'e') return '⏱ ' + t('chat.quoteTimed');
  if (kind === 'x') return t('chat.quoteDeleted');
  return s;
}

function peerNameFor(fp) {
  return loadContacts().find((c) => c.fingerprint === fp)?.alias || activeConn?.peerAlias || t('chat.contact');
}

const refOf = (m) => makeRef({ id: m.id, out: m.outgoing, kind: m.kind, text: m.kind === 'f' ? m.name : m.text, ttl: m.ttlSec });

function makeQuote(re, container, fp) {
  const root = container.closest('.chat-log') || container;
  const original = re.t === 'x' || re.t === 'e' ? null
    : root.querySelector(`[data-msg-id="${re.id}"]`)?._msg;
  const ref = (original && refOf(original)) || re;   // fa fede il messaggio che ho io
  const box = document.createElement('button');
  box.type = 'button';
  box.className = 'msg-quote';
  box.dataset.quoteId = re.id;
  const who = document.createElement('span');
  who.className = 'msg-quote-who';
  who.textContent = ref.out ? t('chat.you') : peerNameFor(fp || activeConn?.peerFingerprint);
  const what = document.createElement('span');
  what.className = 'msg-quote-text';
  what.textContent = refLabel(ref);
  box.append(who, what);
  box.addEventListener('click', () => {
    const el = root.querySelector(`[data-msg-id="${re.id}"]`);
    if (!el) { toast(t('chat.quoteMissing')); return; }
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    el.classList.remove('msg-flash');
    void el.offsetWidth;   // riavvia l'animazione
    el.classList.add('msg-flash');
  });
  return box;
}

function newBubble(outgoing, { re, container, fp }) {
  const div = document.createElement('div');
  div.className = 'msg ' + (outgoing ? 'out' : 'in');
  if (re) div.appendChild(makeQuote(re, container, fp));
  return div;
}

/** Testo nuovo a video, anche dove è citato. */
function setMsgText(div, text, { edited = true } = {}) {
  if (!div?._msg || div._msg.kind !== 'm') return;
  div._msg.text = text;
  div.querySelector('.msg-text').textContent = text;
  if (edited && !div._msg.edited) {
    div._msg.edited = true;
    div.querySelector('.meta')?.prepend(editedTag());
  }
  if (!div._msg.ttlSec) {
    for (const q of $('chat-log').querySelectorAll(`[data-quote-id="${div._msg.id}"] .msg-quote-text`)) q.textContent = refLabel(refOf(div._msg));
  }
  chatSearch.refresh();
}

function editedTag() {
  const tag = document.createElement('span');
  tag.className = 'msg-edited';
  tag.textContent = t('chat.edited') + ' · ';
  return tag;
}

/** Un messaggio eliminato non deve sopravvivere nelle risposte che lo citano. */
function forgetQuoted(id, fp) {
  if (!id) return;
  for (const q of document.querySelectorAll(`[data-quote-id="${id}"] .msg-quote-text`)) q.textContent = t('chat.quoteDeleted');
  sessionHistoryBuf = scrubRefs(sessionHistoryBuf, id);
  const waiting = pendingOutbox.get(fp);
  if (waiting?.some((it) => it.re?.id === id)) setOutbox(fp, scrubRefs(waiting, id));
  if (composeRef?.id === id) clearComposeRef();
}

/* ---------- azioni su un messaggio: menu e scorrimento ---------- */

async function deleteMessage(div) {
  const { id, outgoing, fp, historyOnly } = div._msg;
  const canSyncRemote = !historyOnly && outgoing && id && activeConn?.channel && !activeConn.gone;
  const promptKey = canSyncRemote ? 'chat.delOutConfirm' : 'chat.delInConfirm';
  if (!(await confirmModal(t(promptKey), { danger: true, okText: t('chat.delBtn') }))) return;
  removeChatElement(div);
  const targetFp = fp || activeConn?.peerFingerprint;
  if (id && !historyOnly) {
    sessionHistoryBuf = sessionHistoryBuf.filter((item) => item.id !== id);
  }
  if (id && targetFp && isSavedContactFp(targetFp)) {
    deleteHistoryEntry(targetFp, id).catch(() => {});
  }
  if (id && outgoing && pendingOutbox.has(targetFp)) {
    setOutbox(targetFp, pendingOutbox.get(targetFp).filter((it) => it.id !== id));
    refreshChatOffer();
  }
  forgetQuoted(id, targetFp);
  if (canSyncRemote && activeConn?.channel?.readyState === 'open') {
    sendEncryptedPayload(JSON.stringify({ k: 'del', id })).catch(() => {});
  }
  if (historyOnly && $('history-log') && !$('history-log').querySelector('.msg:not(.system)')) {
    clearLogElements($('history-log'));
    addSystemMsg(t('history.empty', { alias: activeHistoryContact?.alias || '' }), $('history-log'));
  }
}

const canReplyTo = (m) => Boolean(m.id && !m.historyOnly && canCompose());
const canEditMsg = (m) => canReplyTo(m) && m.outgoing && m.kind === 'm';

let sheetMsg = null;
function openMsgSheet(div) {
  const m = div._msg;
  sheetMsg = div;
  $('msg-sheet-preview').textContent = refLabel(m.kind === 'm' ? { t: 'm', s: m.text } : { t: m.kind, s: m.name });
  $('msg-sheet-reply').hidden = !canReplyTo(m);
  $('msg-sheet-copy').hidden = m.kind !== 'm' && m.kind !== 'l';
  $('msg-sheet-edit').hidden = !canEditMsg(m);
  $('msg-sheet').hidden = false;
  $('menu-backdrop').hidden = false;
}
function closeMsgSheet() {
  if ($('msg-sheet').hidden) return;
  sheetMsg = null;
  $('msg-sheet').hidden = true;
  $('msg-sheet-preview').textContent = '';
  $('menu-backdrop').hidden = true;
}
const onSheet = (id, fn) => $(id).addEventListener('click', () => {
  const div = sheetMsg;
  closeMsgSheet();
  if (div?.isConnected) fn(div);
});
onSheet('msg-sheet-reply', (div) => startReply(div));
onSheet('msg-sheet-edit', (div) => startEdit(div));
onSheet('msg-sheet-delete', (div) => { deleteMessage(div); });
onSheet('msg-sheet-copy', async (div) => {
  toast(t(await copyTextToClipboard(div._msg.text) ? 'chat.copied' : 'host.copyFail'));
});
$('msg-sheet-cancel').addEventListener('click', closeMsgSheet);
$('menu-backdrop').addEventListener('click', closeMsgSheet);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeMsgSheet(); });

const SWIPE_REPLY_PX = 56;
const SWIPE_EDGE_PX = 24;    // dal bordo parte il gesto "indietro" del telefono

/** Tenere premuto (o tasto destro) apre il menu; scorrere verso destra risponde. */
function attachMessageActions(div, info) {
  div._msg = info;
  if (info.id) div.dataset.msgId = info.id;
  div.dataset.msgOut = info.outgoing ? '1' : '0';

  let timer = 0;
  let startX = 0;
  let startY = 0;
  let swipe = 0;       // 0 no · 1 possibile · 2 in corso
  let armed = false;
  let opened = false;  // questo tocco ha aperto il menu
  const openSheet = () => { opened = true; openMsgSheet(div); };
  const cancelPress = () => { if (timer) { clearTimeout(timer); timer = 0; } };
  const endSwipe = () => {
    const reply = swipe === 2 && armed;
    if (swipe === 2) { div.style.transform = ''; div.classList.remove('swiping', 'swipe-armed'); }
    swipe = 0;
    armed = false;
    return reply;
  };

  div.addEventListener('pointerdown', (e) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    startX = e.clientX;
    startY = e.clientY;
    opened = false;
    cancelPress();
    swipe = e.pointerType !== 'mouse' && e.isPrimary && startX > SWIPE_EDGE_PX
      && !e.target.closest?.('audio') && canReplyTo(info) ? 1 : 0;
    timer = setTimeout(() => { timer = 0; if (swipe !== 2) { swipe = 0; openSheet(); } }, 520);
  });
  div.addEventListener('pointermove', (e) => {
    const dx = e.clientX - startX;
    const dy = Math.abs(e.clientY - startY);
    if (timer && (Math.abs(dx) > 10 || dy > 10)) cancelPress();
    if (swipe === 1 && (dy > 12 || dx < -12)) swipe = 0;
    if (swipe === 1 && dx > 12 && dx > dy * 1.5) {
      swipe = 2;
      div.classList.add('swiping');
      try { div.setPointerCapture(e.pointerId); } catch { /* puntatore già rilasciato */ }
    }
    if (swipe !== 2) return;
    div.style.transform = `translateX(${Math.max(0, Math.min(dx, SWIPE_REPLY_PX + 16))}px)`;
    if ((dx >= SWIPE_REPLY_PX) !== armed) {
      armed = !armed;
      div.classList.toggle('swipe-armed', armed);
      if (armed) { try { navigator.vibrate?.(12); } catch { /* non disponibile */ } }
    }
  });
  div.addEventListener('pointerup', () => { cancelPress(); if (endSwipe()) startReply(div); });
  div.addEventListener('pointercancel', () => { cancelPress(); endSwipe(); });
  div.addEventListener('pointerleave', cancelPress);
  div.addEventListener('contextmenu', (e) => {
    e.preventDefault();
    cancelPress();
    if (swipe !== 2) openSheet();
  });
  // alzando il dito, lo stesso tocco premerebbe la voce del menu comparsa sotto
  div.addEventListener('touchend', (e) => { if (opened && e.cancelable) e.preventDefault(); }, { passive: false });
}

/* ---------- risposta o modifica in corso (barra sopra il campo) ---------- */

let composeRef = null;   // { mode: 'reply'|'edit', id, re, draft }

function showComposeRef(title, preview) {
  $('compose-ref-title').textContent = title;
  $('compose-ref-text').textContent = preview;
  const log = $('chat-log');
  const atEnd = log.scrollHeight - log.scrollTop - log.clientHeight < 60;
  $('compose-ref').hidden = false;
  if (atEnd) log.scrollTop = log.scrollHeight;   // la barra non deve coprire l'ultimo messaggio
  const input = $('input-message');
  try { input.focus({ preventScroll: true }); input.setSelectionRange(input.value.length, input.value.length); } catch { /* campo disabilitato */ }
}

function startReply(div) {
  const m = div._msg;
  if (!canReplyTo(m)) return;
  const re = refOf(m);
  if (!re) return;
  clearComposeRef();
  composeRef = { mode: 'reply', id: m.id, re };
  showComposeRef(t('chat.replyTo', { alias: m.outgoing ? t('chat.yourself') : peerNameFor(activeConn.peerFingerprint) }), refLabel(re));
}

function startEdit(div) {
  const m = div._msg;
  if (!canEditMsg(m)) return;
  clearComposeRef();
  composeRef = { mode: 'edit', id: m.id, draft: $('input-message').value };
  $('input-message').value = m.text;
  autoResizeCompose();
  showComposeRef(t('chat.editing'), m.text.replace(/\s+/g, ' '));
}

/** Annulla; dopo una modifica torna ciò che si stava scrivendo. */
function clearComposeRef() {
  if (!composeRef) return;
  const { mode, draft } = composeRef;
  composeRef = null;
  $('compose-ref').hidden = true;
  $('compose-ref-title').textContent = '';
  $('compose-ref-text').textContent = '';
  if (mode === 'edit') { $('input-message').value = draft || ''; autoResizeCompose(); }
}
$('btn-compose-ref-clear').addEventListener('click', clearComposeRef);
$('input-message').addEventListener('keydown', (e) => { if (e.key === 'Escape') clearComposeRef(); });

/** Aggiorna un testo in memoria e in cronologia. true se il messaggio c'era. */
async function storeEdit(fp, id, text, out) {
  const buf = editEntries(sessionHistoryBuf, id, text, out);
  if (buf) sessionHistoryBuf = buf;
  const saved = isSavedContactFp(fp) && await editHistoryEntry(fp, id, text, out).catch(() => false);
  return Boolean(buf || saved);
}

const editWaiters = new Map();   // id -> { plain }: conferme attese per una modifica

async function sendEdit({ id, text, ttl }) {
  // la conferma del messaggio originale può arrivare ancora: non è quella della modifica
  const plain = findMsg(id, true)?.querySelector('.msg-status')?.dataset.status === 'sent';
  editWaiters.set(id, { plain });
  await sendEncryptedPayload(JSON.stringify({ k: 'm', id, text, ed: 1, ttl }));
}

/** Conferma dal contatto. Chi ha una versione vecchia ignora la modifica e conferma senza `ed`. */
function onAck(id, isEdit) {
  const w = editWaiters.get(id);
  if (w && isEdit) editWaiters.delete(id);
  else if (w?.plain) w.plain = false;
  else if (w) {
    editWaiters.delete(id);
    addSystemMsg(t('chat.editOld', { alias: activeConn?.peerAlias || '' }));
  }
  setMsgStatus(id, 'delivered');
  ackWaiters.get(id)?.();
}

async function applyEdit(id, text) {
  const div = findMsg(id, true);
  const fp = activeConn?.peerFingerprint;
  if (!div || !fp) return;
  const queue = pendingOutbox.get(fp) || [];
  const unsent = queue.find((it) => it.id === id && !it.ed);
  setMsgText(div, text, { edited: !unsent });
  if (unsent) {   // non è ancora partito: il contatto vedrà solo il testo finale
    setOutbox(fp, queue.map((it) => (it === unsent ? { ...it, text } : it)));
    return;
  }
  storeEdit(fp, id, text, true);
  const ttl = div._msg.ttlSec || 0;
  const without = () => (pendingOutbox.get(fp) || []).filter((it) => it.id !== id);
  if (queue.some((it) => it.id === id)) setOutbox(fp, without());
  if (chatIsOpen()) {
    try {
      await sendEdit({ id, text, ttl });
      setMsgStatus(id, 'sent');
      return;
    } catch { /* caduta la linea: resta in attesa */ }
  }
  // non chiama il contatto: una correzione può aspettare il prossimo collegamento
  setOutbox(fp, [...without(), { id, text, ed: true, ttl, ts: Date.now(), disk: !ttl && isHistoryEnabled() && isSavedContactFp(fp) }]);
  setMsgStatus(id, 'queued');
  refreshChatOffer();
}

/** Il contatto ha modificato un SUO messaggio. */
async function receiveEdit(id, text, ttl, re) {
  const fp = activeConn?.peerFingerprint;
  sendEncryptedPayload(JSON.stringify({ k: 'ack', id, ed: 1 })).catch(() => {});
  const known = findMsg(id, false)?._msg.kind === 'm';
  const stored = await storeEdit(fp, id, text, false);
  if (activeConn?.peerFingerprint !== fp) return;
  const div = findMsg(id, false);
  if (div) { setMsgText(div, text); return; }
  // originale mai visto qui (cronologia spenta): meglio mostrarlo che perderlo; a tempo = già scaduto
  if (known || stored || ttl) return;
  addChatMsg(text, false, { id, re, edited: true });
  persistChatEntry(fp, { id, t: 'm', out: false, ts: Date.now(), text, ed: true });
}

function msgStatusGlyph(status) {
  if (status === 'queued') return '⏳';
  if (status === 'delivered') return '✓✓';
  if (status === 'sent') return '✓';
  return '';
}

function appendMsgMeta(div, { outgoing, ttlSec = 0, ts = null, historyOnly = false, status = null, edited = false }) {
  const meta = document.createElement('span');
  meta.className = 'meta';
  meta.textContent = new Date(ts || Date.now()).toLocaleTimeString('it-IT', { hour: '2-digit', minute: '2-digit' })
    + (ttlSec > 0 ? ' · ⏱' + ttlSec + 's' : '');
  if (edited) meta.prepend(editedTag());
  div.appendChild(meta);
  if (outgoing && !historyOnly && status) setStatusGlyph(meta, status);
}

function setStatusGlyph(meta, status) {
  let st = meta.querySelector('.msg-status');
  if (!st) {
    st = document.createElement('span');
    st.className = 'msg-status';
    meta.appendChild(st);
  }
  st.dataset.status = status;
  st.textContent = msgStatusGlyph(status);
  st.classList.toggle('delivered', status === 'delivered');
}

function setMsgStatus(msgId, status) {
  const meta = findMsg(msgId, true)?.querySelector('.meta');
  if (meta) setStatusGlyph(meta, status);
}

function addChatMsg(text, outgoing, { id = null, ttlSec = 0, ts = null, container = $('chat-log'), fp = null, historyOnly = false, scroll = true, status = null, re = null, edited = false } = {}) {
  const div = newBubble(outgoing, { re, container, fp });
  const body = document.createElement('span');
  body.className = 'msg-text';
  body.textContent = text; // SEMPRE textContent: mai innerHTML
  div.appendChild(body);
  appendMsgMeta(div, { outgoing, ttlSec, ts, historyOnly, status, edited });
  attachMessageActions(div, { kind: 'm', text, id, outgoing, fp, historyOnly, ttlSec, edited });
  container.appendChild(div);
  if (scroll) container.scrollTop = container.scrollHeight;
  if (container === $('chat-log')) chatSearch.refresh();
  if (!historyOnly && ttlSec > 0) setTimeout(() => removeChatElement(div), ttlSec * 1000);
}

function addFileMsg({ name, mime, bytes }, outgoing, { id = null, ttlSec = 0, ts = null, container = $('chat-log'), fp = null, historyOnly = false, scroll = true, status = null, re = null } = {}) {
  const div = newBubble(outgoing, { re, container, fp });
  const label = document.createElement('div');
  label.textContent = name;
  div.appendChild(label);
  const blobUrl = URL.createObjectURL(new Blob([bytes], { type: mime || 'application/octet-stream' }));
  div._revokeBlob = () => URL.revokeObjectURL(blobUrl);
  if (mime?.startsWith('image/')) {
    const img = document.createElement('img');
    img.className = 'msg-file-img';
    img.alt = name;
    img.src = blobUrl;
    img.addEventListener('click', () => openImageLightbox(blobUrl, name));
    div.appendChild(img);
  } else if (mime?.startsWith('audio/')) {
    const audio = document.createElement('audio');
    audio.className = 'msg-file-audio';
    audio.controls = true;
    audio.preload = 'metadata';
    audio.src = blobUrl;
    div.appendChild(audio);
  } else {
    const a = document.createElement('a');
    a.className = 'msg-file-link';
    a.href = blobUrl;
    a.download = String(name || 'file').replace(/[\\/:*?"<>|]/g, '_');
    a.textContent = t('chat.download', { kb: Math.max(1, Math.round(bytes.length / 1024)) });
    div.appendChild(a);
  }
  appendMsgMeta(div, { outgoing, ttlSec, ts, historyOnly, status });
  attachMessageActions(div, { kind: fileKind(mime), name, id, outgoing, fp, historyOnly, ttlSec });
  container.appendChild(div);
  if (scroll) container.scrollTop = container.scrollHeight;
  if (container === $('chat-log')) chatSearch.refresh();
  if (!historyOnly && ttlSec > 0) setTimeout(() => removeChatElement(div), ttlSec * 1000);
}

function addLocationMsg({ lat, lon, acc = null }, outgoing, { id = null, ttlSec = 0, ts = null, container = $('chat-log'), fp = null, historyOnly = false, scroll = true, status = null } = {}) {
  const div = document.createElement('div');
  div.className = 'msg ' + (outgoing ? 'out' : 'in');
  const box = document.createElement('div');
  box.className = 'msg-loc';
  const coords = document.createElement('div');
  coords.className = 'msg-loc-coords';
  const latStr = Number(lat).toFixed(5);
  const lonStr = Number(lon).toFixed(5);
  coords.textContent = latStr + ', ' + lonStr
    + (Number.isFinite(acc) && acc > 0 ? ' (' + t('chat.locAcc', { m: Math.round(acc) }) + ')' : '');
  const link = document.createElement('a');
  link.className = 'msg-loc-link';
  link.href = 'https://www.openstreetmap.org/?mlat=' + encodeURIComponent(latStr)
    + '&mlon=' + encodeURIComponent(lonStr) + '#map=16/' + encodeURIComponent(latStr) + '/' + encodeURIComponent(lonStr);
  link.target = '_blank';
  link.rel = 'noopener noreferrer';
  link.textContent = t('chat.locOpenMap');
  box.appendChild(coords);
  box.appendChild(link);
  div.appendChild(box);
  appendMsgMeta(div, { outgoing, ttlSec, ts, historyOnly, status });
  attachMessageActions(div, { kind: 'l', text: latStr + ', ' + lonStr, id, outgoing, fp, historyOnly, ttlSec });
  container.appendChild(div);
  if (scroll) container.scrollTop = container.scrollHeight;
  if (container === $('chat-log')) chatSearch.refresh();
  if (!historyOnly && ttlSec > 0) setTimeout(() => removeChatElement(div), ttlSec * 1000);
}

/* ---------- allegato in attesa, vocale, posizione & typing ---------- */

let localTyping = false;
let localTypingTimer = null;
let lastTypingSentAt = 0;
let peerTypingTimer = null;

function sendTypingPacket(on) {
  if (!activeConn?.channel || !activeConn?.session || activeConn.gone || activeConn.channel.readyState !== 'open') return;
  sendEncryptedPayload(JSON.stringify({ k: 'typing', on: Boolean(on) })).catch(() => {});
}

function stopLocalTyping(notify = true) {
  clearTimeout(localTypingTimer);
  localTypingTimer = null;
  if (localTyping && notify) sendTypingPacket(false);
  localTyping = false;
}

function setPeerTyping(on) {
  if (!activeConn) return;
  activeConn.peerTyping = Boolean(on);
  clearTimeout(peerTypingTimer);
  peerTypingTimer = null;
  if (activeConn.peerTyping) {
    peerTypingTimer = setTimeout(() => {
      if (activeConn) {
        activeConn.peerTyping = false;
        refreshChatHeaderStatus();
      }
    }, 4000);
  }
  refreshChatHeaderStatus();
}

function closeAttachMenu() {
  if ($('attach-menu')) $('attach-menu').hidden = true;
}

let voiceRecorder = null;
let voiceStream = null;
let voiceChunks = [];
let voiceTimerId = null;
let voiceStartMs = 0;
let voiceDiscard = false;

function formatVoiceTime(ms) {
  const sec = Math.max(0, Math.floor(ms / 1000));
  const m = String(Math.floor(sec / 60)).padStart(2, '0');
  const s = String(sec % 60).padStart(2, '0');
  return m + ':' + s;
}

function cleanupVoiceStream() {
  clearInterval(voiceTimerId);
  voiceTimerId = null;
  if (voiceStream) {
    for (const tr of voiceStream.getTracks()) { try { tr.stop(); } catch {} }
    voiceStream = null;
  }
  voiceRecorder = null;
  if ($('voice-rec-bar')) $('voice-rec-bar').hidden = true;
}

function stopVoiceRecording(discard = false) {
  voiceDiscard = Boolean(discard);
  if (voiceRecorder && voiceRecorder.state !== 'inactive') {
    try { voiceRecorder.stop(); } catch { cleanupVoiceStream(); }
  } else {
    cleanupVoiceStream();
  }
}

async function startVoiceRecording() {
  if (!canCompose()) return;
  const peerFp = activeConn.peerFingerprint;
  if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
    toast(t('chat.voiceNoMic'), 5000);
    return;
  }
  stopVoiceRecording(true);
  clearPendingAttachment();
  try {
    voiceStream = await navigator.mediaDevices.getUserMedia({ audio: true });
  } catch {
    toast(t('chat.voiceNoMic'), 5000);
    return;
  }
  const preferred = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4', 'audio/ogg;codecs=opus'];
  const mimeType = preferred.find((m) => MediaRecorder.isTypeSupported?.(m)) || '';
  voiceChunks = [];
  voiceDiscard = false;
  try {
    voiceRecorder = mimeType ? new MediaRecorder(voiceStream, { mimeType }) : new MediaRecorder(voiceStream);
  } catch {
    cleanupVoiceStream();
    toast(t('chat.voiceNoMic'), 5000);
    return;
  }
  voiceRecorder.ondataavailable = (ev) => {
    if (ev.data && ev.data.size > 0) voiceChunks.push(ev.data);
  };
  voiceRecorder.onstop = async () => {
    const discard = voiceDiscard;
    const recMime = voiceRecorder?.mimeType || mimeType || 'audio/webm';
    const chunks = voiceChunks.slice();
    voiceChunks = [];
    cleanupVoiceStream();
    if (discard || !chunks.length || !canCompose(peerFp)) return;
    try {
      const blob = new Blob(chunks, { type: recMime });
      const bytes = new Uint8Array(await blob.arrayBuffer());
      if (bytes.byteLength > MAX_FILE_BYTES) {
        toast(t('chat.fileFailed', { err: 'max 5 MB' }), 5000);
        return;
      }
      const ext = recMime.includes('mp4') ? 'm4a' : recMime.includes('ogg') ? 'ogg' : 'webm';
      const now = new Date();
      const hhmm = String(now.getHours()).padStart(2, '0') + String(now.getMinutes()).padStart(2, '0');
      const name = 'vocale-' + hhmm + '.' + ext;
      stagePreparedAttachment({ name, mime: recMime.split(';')[0], bytes });
    } catch (err) {
      toast(t('chat.fileFailed', { err: errMsg(err) }), 5000);
    }
  };
  voiceStartMs = Date.now();
  if ($('voice-rec-timer')) $('voice-rec-timer').textContent = '00:00';
  if ($('voice-rec-bar')) $('voice-rec-bar').hidden = false;
  voiceTimerId = setInterval(() => {
    const elapsed = Date.now() - voiceStartMs;
    if ($('voice-rec-timer')) $('voice-rec-timer').textContent = formatVoiceTime(elapsed);
    if (elapsed >= 180000) stopVoiceRecording(false);
  }, 500);
  voiceRecorder.start();
}

function stagePreparedAttachment(prep) {
  clearPendingAttachment();
  let previewUrl = null;
  if (prep.mime?.startsWith('image/')) {
    previewUrl = URL.createObjectURL(new Blob([prep.bytes], { type: prep.mime }));
    $('pending-attach-thumb').src = previewUrl;
    $('pending-attach-thumb').hidden = false;
  } else if (prep.mime?.startsWith('audio/')) {
    previewUrl = URL.createObjectURL(new Blob([prep.bytes], { type: prep.mime }));
    $('pending-attach-audio').src = previewUrl;
    $('pending-attach-audio').hidden = false;
  }
  $('pending-attach-name').textContent = prep.name;
  $('pending-attach-size').textContent = Math.max(1, Math.round(prep.bytes.length / 1024)) + ' KB · '
    + (prep.mime?.startsWith('audio/') ? t('chat.voiceReady') : t('chat.attachReady'));
  pendingAttachment = { prep, previewUrl };
  $('pending-attach').hidden = false;
}

async function sendCurrentLocation() {
  if (!canCompose()) return;
  const peerFp = activeConn.peerFingerprint;
  if (!navigator.geolocation?.getCurrentPosition) {
    toast(t('chat.locErr', { err: 'unsupported' }), 5000);
    return;
  }
  toast(t('chat.locGetting'), 2500);
  navigator.geolocation.getCurrentPosition(async (pos) => {
    if (!canCompose(peerFp)) return;
    const lat = Number(pos.coords.latitude);
    const lon = Number(pos.coords.longitude);
    const acc = Number.isFinite(pos.coords.accuracy) ? Math.round(pos.coords.accuracy) : null;
    if (!Number.isFinite(lat) || !Number.isFinite(lon)) return;
    if (!chatIsOpen()) { queueOutgoing([{ t: 'l', lat, lon, acc }]); return; }
    const ttl = chatTtlSec;
    const msgId = toHex(crypto.getRandomValues(new Uint8Array(8)));
    try {
      await sendEncryptedPayload(JSON.stringify({ k: 'loc', id: msgId, lat, lon, acc, ttl }));
      addLocationMsg({ lat, lon, acc }, true, { id: msgId, ttlSec: ttl, status: 'sent' });
      if (!ttl) {
        persistChatEntry(activeConn.peerFingerprint, {
          id: msgId, t: 'l', out: true, ts: Date.now(), lat, lon, acc,
        });
      }
    } catch (err) {
      toast(t('chat.sendFailed', { err: errMsg(err) }), 5000);
    }
  }, (err) => {
    toast(t('chat.locErr', { err: err?.message || String(err?.code || 'denied') }), 5000);
  }, { enableHighAccuracy: true, timeout: 12000, maximumAge: 30000 });
}

function clearPendingAttachment() {
  if (pendingAttachment?.previewUrl) {
    try { URL.revokeObjectURL(pendingAttachment.previewUrl); } catch {}
  }
  pendingAttachment = null;
  if ($('pending-attach')) $('pending-attach').hidden = true;
  if ($('pending-attach-thumb')) { $('pending-attach-thumb').hidden = true; $('pending-attach-thumb').src = ''; }
  if ($('pending-attach-audio')) {
    try { $('pending-attach-audio').pause(); } catch {}
    $('pending-attach-audio').hidden = true;
    $('pending-attach-audio').removeAttribute('src');
  }
  if ($('pending-attach-name')) $('pending-attach-name').textContent = '';
  if ($('pending-attach-size')) $('pending-attach-size').textContent = '';
}

$('btn-pending-clear').addEventListener('click', clearPendingAttachment);

async function sendEncryptedPayload(payloadText) {
  if (!activeConn?.channel || !activeConn?.session || activeConn.gone || activeConn.channel.readyState !== 'open') {
    throw new Error(t('chat.peerGoneSend'));
  }
  const frame = await encryptMessage(activeConn.session, payloadText);
  const out = { t: 'msg', n: frame.n, ct: toB64(frame.ct) };
  if (frame.dh) out.dh = frame.dh;
  if (typeof frame.pn === 'number') out.pn = frame.pn;
  activeConn.channel.send(JSON.stringify(out));
}

// Lightbox immagini (pop-up fullscreen + download)
function openImageLightbox(src, name) {
  const wrap = $('img-lightbox');
  const imgEl = $('img-lightbox-img');
  const dlEl = $('btn-lightbox-dl');
  if (!wrap || !imgEl || !dlEl) return;
  imgEl.src = src;
  imgEl.alt = name || 'image';
  dlEl.href = src;
  dlEl.download = String(name || 'image.jpg').replace(/[\\/:*?"<>|]/g, '_');
  wrap.hidden = false;
}
function closeImageLightbox() {
  const wrap = $('img-lightbox');
  if (wrap) wrap.hidden = true;
  if ($('img-lightbox-img')) $('img-lightbox-img').removeAttribute('src');
}
$('btn-lightbox-close').addEventListener('click', closeImageLightbox);
$('img-lightbox').addEventListener('click', (e) => {
  if (e.target === $('img-lightbox')) closeImageLightbox();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && $('img-lightbox') && !$('img-lightbox').hidden) closeImageLightbox();
});

// Messaggi, file e posizioni inviati mentre il contatto non è collegato: partono
// al prossimo collegamento. Sopravvivono alla chiusura dell'app (cifrati su disco),
// tranne quelli effimeri o con la cronologia spenta, che restano solo in RAM.
// Voci: { id, ts, ttl, disk, re? } + { text, ed? } | { t:'f', name, mime, size, bytes? } | { t:'l', lat, lon, acc }
// `ed` = modifica di un messaggio già consegnato, con lo stesso id
const pendingOutbox = new Map();
let outboxReady = Promise.resolve();
let chatOpenSeq = 0;             // conversazione a video: chi carica file da disco controlla che sia ancora quella
const OUTBOX_MAX_FILE_BYTES = 30 * 1024 * 1024;   // allegati in attesa per contatto

function setOutbox(fp, items) {
  if (!fp) return;
  if (items.length) pendingOutbox.set(fp, items);
  else pendingOutbox.delete(fp);
  saveOutbox(fp, items.filter((it) => it.disk)).then((failed) => {
    if (!failed.length) return;
    for (const it of pendingOutbox.get(fp) || []) if (failed.includes(it.id)) it.disk = false;
    toast(t('chat.queueRamOnly'), 7000);
  }).catch(() => { /* resta in RAM */ });
}

/** Il canale con il contatto è aperto: si invia subito. */
function chatIsOpen() {
  return Boolean(activeConn?.channel && activeConn.session && !activeConn.gone && activeConn.channel.readyState === 'open');
}

/** Si può scrivere o allegare: subito, oppure lasciando in attesa. `fp` = ancora con lui. */
function canCompose(fp = activeConn?.peerFingerprint) {
  if (!activeConn || activeConn.peerFingerprint !== fp) return false;
  if (chatIsOpen() || activeConn.calling) return true;
  if (activeConn.idle) return Boolean(callableContact(fp));
  return Boolean(activeConn.peerAway && !activeConn.explicitBye);
}

/** Mostra una voce in attesa. I file riletti da disco vanno prima caricati. */
function renderOutboxItem(item, status) {
  if (item.ed) {   // il messaggio è già in chat, con il testo nuovo
    setMsgStatus(item.id, status);
    return;
  }
  const opts = { id: item.id, ttlSec: item.ttl, ts: item.ts, status, re: item.re || null };
  if (item.t === 'f') {
    if (item.bytes) addFileMsg({ name: item.name, mime: item.mime, bytes: item.bytes }, true, opts);
  } else if (item.t === 'l') addLocationMsg(item, true, opts);
  else addChatMsg(item.text, true, opts);
}

async function loadItemBytes(fp, item) {
  if (item.t === 'f' && !item.bytes) item.bytes = await loadOutboxFile(fp, item.id).catch(() => null);
  return item;
}

/** Mette in attesa e avvisa il contatto (un solo avviso, anche per più voci). */
function queueOutgoing(parts) {
  const fp = activeConn.peerFingerprint;
  const ttl = chatTtlSec;
  const disk = !ttl && isHistoryEnabled() && isSavedContactFp(fp);
  const items = parts.map((p) => ({ ...p, id: toHex(crypto.getRandomValues(new Uint8Array(8))), ttl, ts: Date.now(), disk }));
  setOutbox(fp, [...(pendingOutbox.get(fp) || []), ...items]);
  for (const it of items) renderOutboxItem(it, 'queued');
  touchContact(fp);
  if (activeConn.idle) {
    const saved = callableContact(fp);
    if (saved) startCall(saved, { inChat: true });   // scrivere è il gesto che avvisa il contatto
  } else if (!activeConn.calling) {
    const known = loadContacts().find((c) => c.fingerprint === fp);
    if (known) wakeContactBestEffort(known);
  }
}

function outboxHasRoomFor(bytes) {
  const waiting = pendingOutbox.get(activeConn?.peerFingerprint) || [];
  return waiting.reduce((n, it) => n + (it.t === 'f' ? it.size : 0), bytes.length) <= OUTBOX_MAX_FILE_BYTES;
}

/** Rilegge da disco i messaggi rimasti in attesa dall'ultima apertura. */
function hydrateOutbox() {
  const fps = loadContacts().map((c) => c.fingerprint);
  outboxReady = (async () => {
    for (const fp of fps) {
      const saved = await loadOutbox(fp).catch(() => []);
      const ram = pendingOutbox.get(fp) || [];
      const missing = saved.filter((it) => !ram.some((x) => x.id === it.id));
      if (missing.length) {
        pendingOutbox.set(fp, [...missing.map((it) => ({ ...it, ttl: 0, disk: true })), ...ram]);
      }
    }
    if ($('screen-home').classList.contains('active')) renderHome();
  })();
  return outboxReady;
}

const SEND_BUFFER_MAX = 1024 * 1024;   // oltre, il canale si intasa e può chiudersi
const FILE_ACK_MS = 30000;
const ackWaiters = new Map();          // id del file -> conferma di ricezione

/** Invia un file a pezzi. Si ferma se la chat cambia o se `wanted()` diventa falso. */
async function sendFileFrames({ id, name, mime, bytes, ttl, re }, wanted = () => true) {
  const { channel } = activeConn;
  const push = async (obj) => {
    while (channel.bufferedAmount > SEND_BUFFER_MAX && channel.readyState === 'open') {
      await new Promise((r) => setTimeout(r, 40));
    }
    if (activeConn?.channel !== channel || !wanted()) throw new Error(t('chat.peerGoneSend'));
    await sendEncryptedPayload(JSON.stringify(obj));
  };
  const chunks = channel.isWssOnly ? chunkBytes(bytes, 8 * 1024) : chunkBytes(bytes);
  await push({ k: 'file-start', id, name, mime, total: bytes.length, count: chunks.length });
  for (let i = 0; i < chunks.length; i++) await push({ k: 'file-chunk', id, i, d: toB64(chunks[i]) });
  await push({ k: 'file-end', id, ttl, re: refToWire(re) });
}

/** true quando il contatto conferma di avere il file; false se cade la linea o non conferma. */
function waitFileAck(id, channel) {
  return new Promise((resolve) => {
    const done = (ok) => {
      clearInterval(timer);
      ackWaiters.delete(id);
      channel.removeEventListener('close', onClose);
      resolve(ok);
    };
    const onClose = () => done(false);
    let idleSince = Date.now();
    const timer = setInterval(() => {
      if (channel.readyState !== 'open') done(false);
      else if (channel.bufferedAmount > 0) idleSince = Date.now();   // sta ancora partendo
      else if (Date.now() - idleSince > FILE_ACK_MS) done(false);
    }, 1000);
    ackWaiters.set(id, () => done(true));
    channel.addEventListener('close', onClose);
  });
}

let flushingChannel = null;

/**
 * Consegna ciò che è in attesa, in ordine. Una voce lascia la coda solo dopo
 * l'invio; un file solo dopo la conferma del contatto, perché può interrompersi a
 * metà: in quel caso riparte al prossimo collegamento.
 */
async function flushPendingOutbox(peerFp) {
  await outboxReady;
  const channel = activeConn?.channel;
  const live = () => chatIsOpen() && activeConn.channel === channel && activeConn.peerFingerprint === peerFp;
  if (!peerFp || !channel || !live() || flushingChannel === channel) return;
  flushingChannel = channel;
  const skipped = new Set();
  const queue = () => pendingOutbox.get(peerFp) || [];
  const remove = (id) => { if (queue().some((it) => it.id === id)) setOutbox(peerFp, queue().filter((it) => it.id !== id)); };
  const shown = (id) => $('chat-log').querySelector(`[data-msg-id="${id}"][data-msg-out="1"]`);
  try {
    for (;;) {
      const item = queue().find((it) => !skipped.has(it.id));
      if (!item || !live()) break;
      if (item.t === 'f') {
        await loadItemBytes(peerFp, item);
        if (!live()) break;
        if (!item.bytes) { remove(item.id); continue; }   // illeggibile: non potrà mai partire
        if (!shown(item.id)) renderOutboxItem(item, 'queued');
        const wanted = () => queue().some((it) => it.id === item.id);   // eliminato mentre partiva
        const acked = waitFileAck(item.id, channel);
        try {
          await sendFileFrames(item, wanted);
        } catch (err) {
          ackWaiters.get(item.id)?.();
          if (live() && !wanted()) continue;
          throw err;
        }
        if (!(await acked)) {
          if (live()) setMsgStatus(item.id, 'queued');
          skipped.add(item.id);
          continue;
        }
        setMsgStatus(item.id, 'delivered');
      } else if (item.ed) {
        await sendEdit(item);
        if (!live()) break;
        setMsgStatus(item.id, 'sent');
        const now = queue().find((it) => it.id === item.id);
        if (now === item) remove(item.id);   // modificato di nuovo mentre partiva: si ripassa
        continue;
      } else {
        await sendEncryptedPayload(JSON.stringify(item.t === 'l'
          ? { k: 'loc', id: item.id, lat: item.lat, lon: item.lon, acc: item.acc, ttl: item.ttl }
          : { k: 'm', id: item.id, text: item.text, ttl: item.ttl, re: refToWire(item.re) }));
        if (!live()) break;
        if (shown(item.id)) setMsgStatus(item.id, 'sent');
        else renderOutboxItem(item, 'sent');
      }
      const now = queue().find((it) => it.id === item.id);
      if (!item.ttl && now) persistOutboxItem(peerFp, now);
      if (now && now.text !== item.text) {   // corretto mentre partiva: ora è una modifica
        setOutbox(peerFp, queue().map((it) => (it === now ? { ...now, ed: true, re: undefined } : it)));
        setMsgText(findMsg(item.id, true), now.text);
        continue;
      }
      remove(item.id);
    }
  } catch { /* resta in attesa per il prossimo collegamento */ } finally {
    if (flushingChannel === channel) flushingChannel = null;
    if (activeConn) refreshChatOffer();
  }
}

/** Consegnato: dalla coda passa alla cronologia (i file oltre il limite no, come quelli inviati subito). */
function persistOutboxItem(fp, item) {
  const base = { id: item.id, out: true, ts: item.ts || Date.now(), ...(item.re ? { re: item.re } : {}) };
  if (item.t === 'l') persistChatEntry(fp, { ...base, t: 'l', lat: item.lat, lon: item.lon, acc: item.acc });
  else if (item.t !== 'f') persistChatEntry(fp, { ...base, t: 'm', text: item.text });
  else if (item.size <= MAX_HISTORY_FILE_BYTES) {
    persistChatEntry(fp, { ...base, t: 'f', name: item.name, mime: item.mime, size: item.size, b64: toB64(item.bytes) });
  }
}

// Suoneria Web Audio API per chiamata vocale in arrivo
let vcallRingCtx = null;
let vcallRingTimer = null;

function stopVcallRingtone() {
  clearInterval(vcallRingTimer);
  vcallRingTimer = null;
  if (vcallRingCtx) {
    try { vcallRingCtx.close(); } catch {}
    vcallRingCtx = null;
  }
  try { navigator.vibrate?.(0); } catch {}
}

function startVcallRingtone() {
  stopVcallRingtone();
  const AC = window.AudioContext || window.webkitAudioContext;
  const burst = () => {
    try { navigator.vibrate?.([220, 120, 220]); } catch {}
    if (!ringtoneEnabled() || !AC) return;
    try {
      if (!vcallRingCtx || vcallRingCtx.state === 'closed') vcallRingCtx = new AC();
      const ctx = vcallRingCtx;
      if (ctx.state === 'suspended') ctx.resume().catch(() => {});
      const now = ctx.currentTime;
      for (const offset of [0, 0.45]) {
        const g = ctx.createGain();
        g.gain.setValueAtTime(0.0001, now + offset);
        g.gain.exponentialRampToValueAtTime(0.08, now + offset + 0.02);
        g.gain.setValueAtTime(0.08, now + offset + 0.30);
        g.gain.exponentialRampToValueAtTime(0.0001, now + offset + 0.34);
        g.connect(ctx.destination);
        for (const freq of [440, 480]) {
          const osc = ctx.createOscillator();
          osc.type = 'sine';
          osc.frequency.setValueAtTime(freq, now + offset);
          osc.connect(g);
          osc.start(now + offset);
          osc.stop(now + offset + 0.35);
        }
      }
    } catch { /* autoplay policy o audio non disponibile */ }
  };
  burst();
  vcallRingTimer = setInterval(burst, 2600);
}

// Chiamata vocale E2E (VoIP Opus su WebRTC dedicato, segnalato sul DataChannel cifrato)
const VCALL_VOL_EAR = 0.10;
const VCALL_VOL_SPEAKER = 1.0;

let vcall = null;
let vcallTimerId = null;
let pendingAutoVoiceCallFp = null;

function createUnlockedAudioCtx() {
  const AC = window.AudioContext || window.webkitAudioContext;
  if (!AC) return null;
  try {
    const ctx = new AC();
    if (ctx.state === 'suspended') ctx.resume().catch(() => {});
    return ctx;
  } catch { return null; }
}

function applyVcallVolume() {
  const target = vcall?.speaker ? VCALL_VOL_SPEAKER : VCALL_VOL_EAR;
  const audioEl = $('remote-call-audio');
  if (vcall?.gainNode && vcall?.audioCtx && vcall.audioCtx.state !== 'closed') {
    try {
      if (vcall.audioCtx.state === 'suspended') vcall.audioCtx.resume().catch(() => {});
      vcall.gainNode.gain.setTargetAtTime(target, vcall.audioCtx.currentTime, 0.015);
      if (audioEl) audioEl.muted = true;
      return;
    } catch {}
  }
  if (audioEl) {
    audioEl.muted = false;
    audioEl.volume = target;
  }
}

function attachRemoteVoiceStream(remoteStream) {
  const audioEl = $('remote-call-audio');
  if (!audioEl || !remoteStream) return;
  audioEl.srcObject = remoteStream;
  const target = vcall?.speaker ? VCALL_VOL_SPEAKER : VCALL_VOL_EAR;
  const ctx = vcall?.audioCtx || createUnlockedAudioCtx();
  if (ctx && vcall) {
    try {
      vcall.audioCtx = ctx;
      if (vcall.sourceNode) { try { vcall.sourceNode.disconnect(); } catch {} }
      if (vcall.gainNode) { try { vcall.gainNode.disconnect(); } catch {} }
      const src = ctx.createMediaStreamSource(remoteStream);
      const gain = ctx.createGain();
      gain.gain.setValueAtTime(target, ctx.currentTime);
      src.connect(gain);
      gain.connect(ctx.destination);
      vcall.sourceNode = src;
      vcall.gainNode = gain;
      // Chrome richiede <audio muted> attivo per alimentare createMediaStreamSource
      audioEl.muted = true;
      audioEl.play().catch(() => {});
      if (ctx.state === 'suspended') {
        ctx.resume().then(() => {
          if (vcall?.audioCtx === ctx && ctx.state !== 'running') {
            try { gain.disconnect(); } catch {}
            vcall.gainNode = null;
            audioEl.muted = false;
            audioEl.volume = target;
          }
        }).catch(() => {
          if (vcall?.audioCtx === ctx) {
            vcall.gainNode = null;
            audioEl.muted = false;
            audioEl.volume = target;
          }
        });
      }
      return;
    } catch {
      vcall.gainNode = null;
    }
  }
  audioEl.muted = false;
  audioEl.volume = target;
  audioEl.play().catch(() => {});
}

function setVcallBar({ visible = false, text = '', incoming = false, active = false, muted = false, speaker = false } = {}) {
  const bar = $('voice-call-bar');
  if (!bar) return;
  bar.hidden = !visible;
  if ($('vcall-status')) $('vcall-status').textContent = text;
  if ($('btn-vcall-accept')) $('btn-vcall-accept').hidden = !incoming;
  if ($('btn-vcall-reject')) $('btn-vcall-reject').hidden = !incoming;
  if ($('btn-vcall-mute')) {
    $('btn-vcall-mute').hidden = !active;
    $('btn-vcall-mute').classList.toggle('muted', Boolean(muted));
    $('btn-vcall-mute').textContent = muted ? t('vcall.unmute') : t('vcall.mute');
  }
  if ($('btn-vcall-speaker')) {
    $('btn-vcall-speaker').hidden = !active;
    $('btn-vcall-speaker').classList.toggle('vcall-accept', Boolean(speaker));
    $('btn-vcall-speaker').textContent = speaker ? t('vcall.speakerOn') : t('vcall.speaker');
  }
  if ($('btn-vcall-hangup')) $('btn-vcall-hangup').hidden = !(active || (!incoming && visible));
}

function endVoiceCall(notifyPeer = true) {
  stopVcallRingtone();
  clearInterval(vcallTimerId);
  vcallTimerId = null;
  if (notifyPeer && vcall && activeConn?.channel && !activeConn.gone && activeConn.channel.readyState === 'open') {
    sendEncryptedPayload(JSON.stringify({ k: 'vcall-end' })).catch(() => {});
  }
  if (vcall?.sourceNode) { try { vcall.sourceNode.disconnect(); } catch {} }
  if (vcall?.gainNode) { try { vcall.gainNode.disconnect(); } catch {} }
  if (vcall?.audioCtx && vcall.audioCtx.state !== 'closed') {
    try { vcall.audioCtx.close(); } catch {}
  }
  if (vcall?.stream) {
    for (const tr of vcall.stream.getTracks()) { try { tr.stop(); } catch {} }
  }
  if (vcall?.pc) { try { vcall.pc.close(); } catch {} }
  vcall = null;
  const audioEl = $('remote-call-audio');
  if (audioEl) {
    try { audioEl.pause(); } catch {}
    audioEl.muted = false;
    audioEl.volume = VCALL_VOL_EAR;
    audioEl.srcObject = null;
  }
  setVcallBar({ visible: false });
}

function startVcallTimer() {
  clearInterval(vcallTimerId);
  const startMs = Date.now();
  const tick = () => {
    if (!vcall) return;
    setVcallBar({
      visible: true,
      text: t('vcall.active', { t: formatVoiceTime(Date.now() - startMs) }),
      active: true,
      muted: vcall.muted,
      speaker: vcall.speaker,
    });
  };
  tick();
  vcallTimerId = setInterval(tick, 1000);
}

async function setupVcallPc(stream) {
  const iceServers = await resolveIceServers();
  const pc = createPeer({ useStun: useStun(), iceServers, relayOnly: useRelayOnly() });
  for (const tr of stream.getTracks()) pc.addTrack(tr, stream);
  pc.onicecandidate = (ev) => {
    if (ev.candidate && activeConn?.channel && !activeConn.gone) {
      sendEncryptedPayload(JSON.stringify({ k: 'vcall-ice', cand: ev.candidate.toJSON() })).catch(() => {});
    }
  };
  pc.ontrack = (ev) => {
    if (ev.streams?.[0]) attachRemoteVoiceStream(ev.streams[0]);
  };
  pc.onconnectionstatechange = () => {
    if (!vcall || vcall.pc !== pc) return;
    if (pc.connectionState === 'connected') startVcallTimer();
    else if (pc.connectionState === 'failed' || pc.connectionState === 'closed') endVoiceCall(false);
  };
  return pc;
}

/** Spegne microfono e audio di una chiamata fallita prima di diventare `vcall`. */
function releaseVoiceMedia(stream, audioCtx) {
  if (vcall?.stream === stream) return;   // ci pensa endVoiceCall
  for (const tr of stream.getTracks()) { try { tr.stop(); } catch {} }
  if (audioCtx) { try { audioCtx.close(); } catch {} }
}

async function startVoiceCall() {
  if (!activeConn?.channel || activeConn.gone || activeConn.channel.readyState !== 'open') return;
  if (activeConn.channel.isWssOnly || !isWebRtcAvailable()) {
    toast(t('vcall.noTor'), 5000);
    return;
  }
  if (vcall) { endVoiceCall(true); return; }
  if (!navigator.mediaDevices?.getUserMedia) { toast(t('chat.voiceNoMic'), 5000); return; }
  const audioCtx = createUnlockedAudioCtx();
  let stream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
    });
  } catch {
    if (audioCtx) { try { audioCtx.close(); } catch {} }
    toast(t('chat.voiceNoMic'), 5000);
    return;
  }
  try {
    setVcallBar({ visible: true, text: t('vcall.calling') });
    const pc = await setupVcallPc(stream);
    vcall = { pc, stream, muted: false, speaker: false, audioCtx, sourceNode: null, gainNode: null, pendingIce: [] };
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await sendEncryptedPayload(JSON.stringify({ k: 'vcall-offer', sdp: offer.sdp }));
  } catch (err) {
    releaseVoiceMedia(stream, audioCtx);
    endVoiceCall(false);
    toast(t('chat.sendFailed', { err: errMsg(err) }), 5000);
  }
}

async function acceptIncomingVoiceCall() {
  if (!vcall?.incomingSdp) return;
  stopVcallRingtone();
  const offerSdp = vcall.incomingSdp;
  const queuedIce = vcall.pendingIce || [];
  const audioCtx = createUnlockedAudioCtx();
  let stream;
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
    });
  } catch {
    if (audioCtx) { try { audioCtx.close(); } catch {} }
    toast(t('chat.voiceNoMic'), 5000);
    sendEncryptedPayload(JSON.stringify({ k: 'vcall-reject' })).catch(() => {});
    endVoiceCall(false);
    return;
  }
  try {
    setVcallBar({ visible: true, text: t('vcall.connecting'), active: true });
    const pc = await setupVcallPc(stream);
    vcall = { pc, stream, muted: false, speaker: false, audioCtx, sourceNode: null, gainNode: null, pendingIce: [] };
    await pc.setRemoteDescription({ type: 'offer', sdp: offerSdp });
    for (const c of queuedIce) { try { await pc.addIceCandidate(c); } catch {} }
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    await sendEncryptedPayload(JSON.stringify({ k: 'vcall-answer', sdp: answer.sdp }));
  } catch (err) {
    releaseVoiceMedia(stream, audioCtx);
    endVoiceCall(true);
    toast(t('err.generic', { err: errMsg(err) }), 5000);
  }
}

$('btn-voice-call').addEventListener('click', () => {
  if (activeConn?.idle) callContactByVoice(callableContact(activeConn.peerFingerprint), { inChat: true });
  else startVoiceCall();
});
$('btn-vcall-accept').addEventListener('click', acceptIncomingVoiceCall);
$('btn-vcall-reject').addEventListener('click', () => {
  stopVcallRingtone();
  sendEncryptedPayload(JSON.stringify({ k: 'vcall-reject' })).catch(() => {});
  endVoiceCall(false);
});
$('btn-vcall-hangup').addEventListener('click', () => endVoiceCall(true));
$('btn-vcall-mute').addEventListener('click', () => {
  if (!vcall?.stream) return;
  vcall.muted = !vcall.muted;
  for (const tr of vcall.stream.getAudioTracks()) tr.enabled = !vcall.muted;
  if ($('btn-vcall-mute')) {
    $('btn-vcall-mute').classList.toggle('muted', vcall.muted);
    $('btn-vcall-mute').textContent = vcall.muted ? t('vcall.unmute') : t('vcall.mute');
  }
});
$('btn-vcall-speaker').addEventListener('click', () => {
  if (!vcall) return;
  vcall.speaker = !vcall.speaker;
  applyVcallVolume();
  if ($('btn-vcall-speaker')) {
    $('btn-vcall-speaker').classList.toggle('vcall-accept', vcall.speaker);
    $('btn-vcall-speaker').textContent = vcall.speaker ? t('vcall.speakerOn') : t('vcall.speaker');
  }
});

// Auto-resize textarea compose + Invio = a capo su mobile, invia su desktop (Shift+Invio a capo)
function autoResizeCompose() {
  const el = $('input-message');
  if (!el) return;
  el.style.height = 'auto';
  el.style.height = Math.min(el.scrollHeight, 124) + 'px';
}
$('input-message').addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' || e.shiftKey || e.isComposing) return;
  const isTouch = window.matchMedia?.('(pointer: coarse)')?.matches;
  if (!isTouch) {
    e.preventDefault();
    $('form-compose').requestSubmit();
  }
});

// Mantieni la tastiera mobile aperta quando si tocca Invia
$('btn-send').addEventListener('pointerdown', (e) => { e.preventDefault(); });
$('btn-send').addEventListener('mousedown', (e) => { e.preventDefault(); });

$('input-message').addEventListener('input', () => {
  autoResizeCompose();
  if (!activeConn?.channel || activeConn.gone || activeConn.channel.readyState !== 'open') return;
  const hasText = $('input-message').value.trim().length > 0;
  if (!hasText) {
    stopLocalTyping(true);
    return;
  }
  const now = Date.now();
  if (!localTyping || now - lastTypingSentAt >= 2000) {
    localTyping = true;
    lastTypingSentAt = now;
    sendTypingPacket(true);
  }
  clearTimeout(localTypingTimer);
  localTypingTimer = setTimeout(() => stopLocalTyping(true), 2500);
});
$('input-message').addEventListener('blur', () => { stopLocalTyping(true); });

$('form-compose').addEventListener('submit', async (e) => {
  e.preventDefault();
  closeAttachMenu();
  const text = $('input-message').value.trim();
  const staged = pendingAttachment;
  if ((!text && !staged) || !activeConn) return;
  const canQueue = !chatIsOpen();
  if (!canCompose()) {
    toast(t('chat.peerGoneSend'));
    return;
  }
  if (composeRef?.mode === 'edit') {
    if (!text) return;
    const { id } = composeRef;
    const before = findMsg(id, true)?._msg.text;
    clearComposeRef();
    if (before !== undefined && text !== before) await applyEdit(id, text);
    return;
  }
  if (canQueue && staged && !outboxHasRoomFor(staged.prep.bytes)) {
    toast(t('chat.queueFull', { mb: OUTBOX_MAX_FILE_BYTES / 1024 / 1024 }), 6000);
    return;
  }
  // M-5: svuota PRIMA dell'await per evitare doppi invii o perdita del testo seguente
  $('input-message').value = '';
  autoResizeCompose();
  stopLocalTyping(false);
  if (text) {
    try { $('input-message').focus({ preventScroll: true }); } catch {}
  }
  if (staged) clearPendingAttachment();
  const quoted = composeRef;
  const re = quoted?.re || null;
  clearComposeRef();
  if (canQueue) {
    const parts = [];
    if (staged) parts.push({ t: 'f', ...staged.prep, size: staged.prep.bytes.length });
    if (text) parts.push({ text });
    if (re) parts[0].re = re;
    queueOutgoing(parts);
    return;
  }

  const ttl = chatTtlSec;
  if (staged) {
    const { prep } = staged;
    const peerFp = activeConn.peerFingerprint;
    try {
      const fileId = toHex(crypto.getRandomValues(new Uint8Array(8)));
      await sendFileFrames({ ...prep, id: fileId, ttl, re });
      addFileMsg(prep, true, { id: fileId, ttlSec: ttl, status: 'sent', re });
      if (!ttl && prep.bytes.length <= MAX_HISTORY_FILE_BYTES) {
        persistChatEntry(activeConn.peerFingerprint, {
          id: fileId, t: 'f', out: true, ts: Date.now(),
          name: prep.name, mime: prep.mime, size: prep.bytes.length, b64: toB64(prep.bytes),
          ...(re ? { re } : {}),
        });
      }
    } catch (err) {
      if (canCompose(peerFp) && !pendingAttachment) stagePreparedAttachment(prep);   // caduta la linea: resta pronto
      toast(t('chat.fileFailed', { err: errMsg(err) }), 5000);
    }
  }
  if (text) {
    const msgId = toHex(crypto.getRandomValues(new Uint8Array(8)));
    const quote = staged ? null : re;   // con un allegato la citazione sta lì
    try {
      await sendEncryptedPayload(JSON.stringify({ k: 'm', id: msgId, text, ttl, re: refToWire(quote) }));
      addChatMsg(text, true, { id: msgId, ttlSec: ttl, status: 'sent', re: quote });
      if (!ttl) {
        persistChatEntry(activeConn.peerFingerprint, {
          id: msgId, t: 'm', out: true, ts: Date.now(), text, ...(quote ? { re: quote } : {}),
        });
      }
    } catch (err) {
      const target = quote && findMsg(quote.id, quote.out);
      if (target && !composeRef) startReply(target);
      if (!$('input-message').value) $('input-message').value = text;
      toast(t('chat.sendFailed', { err: errMsg(err) }));
    }
  }
});

$('btn-attach').addEventListener('click', (e) => {
  e.stopPropagation();
  if (!canCompose()) return;
  const menu = $('attach-menu');
  if (menu) menu.hidden = !menu.hidden;
});
document.addEventListener('click', (e) => {
  const menu = $('attach-menu');
  if (!menu || menu.hidden) return;
  if (!menu.contains(e.target) && e.target !== $('btn-attach')) closeAttachMenu();
});
$('attach-opt-photo').addEventListener('click', () => { closeAttachMenu(); $('input-photo').click(); });
$('attach-opt-doc').addEventListener('click', () => { closeAttachMenu(); $('input-file').click(); });
$('attach-opt-voice').addEventListener('click', () => { closeAttachMenu(); startVoiceRecording(); });
$('attach-opt-loc').addEventListener('click', () => { closeAttachMenu(); sendCurrentLocation(); });
$('btn-voice-cancel').addEventListener('click', () => { stopVoiceRecording(true); });
$('btn-voice-stop').addEventListener('click', () => { stopVoiceRecording(false); });

async function handleSelectedFileInput(inputEl) {
  const file = inputEl.files?.[0];
  inputEl.value = '';
  if (!file || !canCompose()) return;
  const peerFp = activeConn.peerFingerprint;
  try {
    const prep = await prepareOutboundFile(file);
    if (!canCompose(peerFp)) return;
    stagePreparedAttachment(prep);
    $('input-message').focus({ preventScroll: true });
  } catch (err) {
    toast(t('chat.fileFailed', { err: errMsg(err) }), 5000);
  }
}
$('input-file').addEventListener('change', () => { handleSelectedFileInput($('input-file')); });
$('input-photo').addEventListener('change', () => { handleSelectedFileInput($('input-photo')); });

async function handleDecryptedMessage(pt, channel) {
  let msg = null;
  if (pt.startsWith('{')) {
    try { msg = JSON.parse(pt); } catch { msg = null; }
  }
  if (msg && typeof msg.k === 'string') {
    if (msg.k === 'bye') {
      if (activeConn && activeConn.channel === channel) {
        activeConn.explicitBye = true;
        activeConn.peerAway = false;
      }
      onPeerGone(channel);
      return;
    }
    if (msg.k === 'typing') {
      setPeerTyping(Boolean(msg.on));
      return;
    }
    if (msg.k === 'away') {
      if (activeConn && activeConn.channel === channel) {
        activeConn.peerAway = Boolean(msg.on);
        if (activeConn.peerAway) activeConn.peerTyping = false;
        else flushPendingOutbox(activeConn.peerFingerprint);
        refreshChatHeaderStatus();
      }
      return;
    }
    if (msg.k === 'vcall-offer' && typeof msg.sdp === 'string') {
      if (vcall || activeConn?.channel?.isWssOnly || !isWebRtcAvailable()) {
        sendEncryptedPayload(JSON.stringify({ k: 'vcall-reject' })).catch(() => {});
        return;
      }
      vcall = { incomingSdp: msg.sdp, pendingIce: [] };
      setVcallBar({ visible: true, text: t('vcall.incoming'), incoming: true });
      startVcallRingtone();
      return;
    }
    if (msg.k === 'vcall-answer' && typeof msg.sdp === 'string') {
      if (vcall?.pc) {
        try {
          await vcall.pc.setRemoteDescription({ type: 'answer', sdp: msg.sdp });
          for (const c of (vcall.pendingIce || [])) { try { await vcall.pc.addIceCandidate(c); } catch {} }
          vcall.pendingIce = [];
        } catch { endVoiceCall(true); }
      }
      return;
    }
    if (msg.k === 'vcall-ice' && msg.cand) {
      if (vcall?.pc && vcall.pc.remoteDescription) {
        try { await vcall.pc.addIceCandidate(msg.cand); } catch {}
      } else if (vcall) {
        vcall.pendingIce = vcall.pendingIce || [];
        vcall.pendingIce.push(msg.cand);
      }
      return;
    }
    if (msg.k === 'vcall-end' || msg.k === 'vcall-reject') {
      if (msg.k === 'vcall-reject') toast(t('vcall.declined'), 3000);
      endVoiceCall(false);
      return;
    }
    if (msg.k === 'pq-init' && msg.alg === 'ML-KEM-768' && typeof msg.ek === 'string') {
      const session = activeConn?.session;
      if (!session || session.isInitiator || session.pqState !== 'pending') return;
      try {
        const ek = fromB64(msg.ek);
        if (ek.length !== ML_KEM_768_EK_BYTES) return;
        const { ct, ss } = mlKem768Encaps(ek);
        await sendEncryptedPayload(JSON.stringify({ k: 'pq-resp', alg: 'ML-KEM-768', ct: toB64(ct) }));
        await mixPqSecret(session, ss);
        if (activeConn?.session === session) {
          setConnStatus('ok', connLabel());
          addSystemMsg(t('chat.pqActive'));
        }
      } catch (err) {
        console.warn('PQ init:', err?.message || err);
      }
      return;
    }
    if (msg.k === 'pq-resp' && msg.alg === 'ML-KEM-768' && typeof msg.ct === 'string') {
      const session = activeConn?.session;
      if (!session || !session.isInitiator || session.pqState !== 'pending' || !session.pqPendingDk) return;
      try {
        const ct = fromB64(msg.ct);
        if (ct.length !== ML_KEM_768_CT_BYTES) return;
        const ss = mlKem768Decaps(session.pqPendingDk, ct);
        session.pqPendingDk.fill(0);
        session.pqPendingDk = null;
        await mixPqSecret(session, ss);
        await sendEncryptedPayload(JSON.stringify({ k: 'pq-ack' }));
        if (activeConn?.session === session) {
          setConnStatus('ok', connLabel());
          addSystemMsg(t('chat.pqActive'));
        }
      } catch (err) {
        console.warn('PQ resp:', err?.message || err);
      }
      return;
    }
    if (msg.k === 'pq-ack') {
      return;
    }
    if (msg.k === 'ttl' && Number.isFinite(msg.sec)) {
      chatTtlSec = Math.max(0, Math.min(86400, msg.sec));
      if ($('menu-ttl')) $('menu-ttl').textContent = t('chat.ttlMenu', { val: chatTtlSec ? chatTtlSec + 's' : 'Off' });
      addSystemMsg(chatTtlSec ? t('chat.ttlSet', { sec: chatTtlSec }) : t('chat.ttlOff'));
      return;
    }
    if (msg.k === 'ack' && typeof msg.id === 'string' && /^[a-f0-9]{16}$/i.test(msg.id)) {
      onAck(msg.id.toLowerCase(), msg.ed === 1);
      return;
    }
    if (msg.k === 'm' && typeof msg.text === 'string') {
      setPeerTyping(false);
      const ttl = Number.isFinite(msg.ttl) ? Math.max(0, msg.ttl) : chatTtlSec;
      const hasValidId = typeof msg.id === 'string' && /^[a-f0-9]{16}$/i.test(msg.id);
      const msgId = hasValidId
        ? msg.id.toLowerCase()
        : toHex(crypto.getRandomValues(new Uint8Array(8)));
      const re = refFromWire(msg.re);
      if (msg.ed === 1 && hasValidId) { receiveEdit(msgId, msg.text, ttl, re); return; }
      // già ricevuto: chi lo ha inviato non ha fatto in tempo a segnarlo
      if (hasValidId && $('chat-log').querySelector(`[data-msg-id="${msgId}"][data-msg-out="0"]`)) {
        sendEncryptedPayload(JSON.stringify({ k: 'ack', id: msgId })).catch(() => {});
        return;
      }
      addChatMsg(msg.text, false, { id: msgId, ttlSec: ttl, re });
      if (hasValidId) {
        sendEncryptedPayload(JSON.stringify({ k: 'ack', id: msgId })).catch(() => {});
      }
      if (!ttl) {
        persistChatEntry(activeConn?.peerFingerprint, {
          id: msgId, t: 'm', out: false, ts: Date.now(), text: msg.text, ...(re ? { re } : {}),
        });
      }
      return;
    }
    if (msg.k === 'del' && typeof msg.id === 'string' && /^[a-f0-9]{16}$/i.test(msg.id)) {
      const delId = msg.id.toLowerCase();
      sessionHistoryBuf = sessionHistoryBuf.filter((item) => item.id !== delId);
      const target = $('chat-log')?.querySelector(`[data-msg-id="${delId}"][data-msg-out="0"]`);
      if (target) removeChatElement(target);
      forgetQuoted(delId, activeConn?.peerFingerprint);
      if (activeConn?.peerFingerprint && isSavedContactFp(activeConn.peerFingerprint)) {
        deleteHistoryEntry(activeConn.peerFingerprint, delId).catch(() => {});
      }
      return;
    }
    if (msg.k === 'wake' && typeof msg.url === 'string' && typeof msg.token === 'string'
        && /^[A-Za-z0-9_-]{16,128}$/.test(msg.token)) {
      try {
        const wake = {
          url: pushBase(msg.url),
          token: msg.token,
          powBits: Number.isInteger(msg.powBits) ? Math.max(0, Math.min(20, msg.powBits)) : 0,
        };
        activeConn.peerWake = wake;
        const known = loadContacts().find((c) => c.fingerprint === activeConn?.peerFingerprint);
        if (known) {
          saveContact({
            alias: known.alias,
            fingerprint: known.fingerprint,
            pk: known.pk,
            ecdhPub: known.ecdhPub,
            wake,
          }, { quiet: true });
        }
      } catch { /* URL non valido */ }
      return;
    }
    if (msg.k === 'file-start' && typeof msg.id === 'string' && Number.isInteger(msg.total)
        && msg.total > 0 && msg.total <= MAX_FILE_BYTES && Number.isInteger(msg.count) && msg.count > 0) {
      incomingFiles.set(msg.id, {
        name: String(msg.name || 'allegato'),
        mime: String(msg.mime || 'application/octet-stream'),
        total: msg.total,
        count: msg.count,
        chunks: [],
        got: 0,
      });
      return;
    }
    if (msg.k === 'file-chunk' && typeof msg.id === 'string' && typeof msg.d === 'string') {
      const rec = incomingFiles.get(msg.id);
      if (!rec) return;
      const chunk = fromB64(msg.d);
      if (rec.got + chunk.length > rec.total) { incomingFiles.delete(msg.id); return; }
      rec.chunks.push(chunk);
      rec.got += chunk.length;
      return;
    }
    if (msg.k === 'loc' && Number.isFinite(msg.lat) && Number.isFinite(msg.lon)
        && msg.lat >= -90 && msg.lat <= 90 && msg.lon >= -180 && msg.lon <= 180) {
      setPeerTyping(false);
      const ttl = Number.isFinite(msg.ttl) ? Math.max(0, msg.ttl) : chatTtlSec;
      const hasValidId = typeof msg.id === 'string' && /^[a-f0-9]{16}$/i.test(msg.id);
      const msgId = hasValidId
        ? msg.id.toLowerCase()
        : toHex(crypto.getRandomValues(new Uint8Array(8)));
      const acc = Number.isFinite(msg.acc) && msg.acc >= 0 ? Math.round(msg.acc) : null;
      addLocationMsg({ lat: msg.lat, lon: msg.lon, acc }, false, { id: msgId, ttlSec: ttl });
      if (hasValidId) {
        sendEncryptedPayload(JSON.stringify({ k: 'ack', id: msgId })).catch(() => {});
      }
      if (!ttl) {
        persistChatEntry(activeConn?.peerFingerprint, {
          id: msgId, t: 'l', out: false, ts: Date.now(), lat: msg.lat, lon: msg.lon, acc,
        });
      }
      return;
    }
    if (msg.k === 'file-end' && typeof msg.id === 'string') {
      setPeerTyping(false);
      const rec = incomingFiles.get(msg.id);
      incomingFiles.delete(msg.id);
      if (!rec || rec.got !== rec.total) return;
      const bytes = reassembleChunks(rec.chunks, rec.total);
      const ttl = Number.isFinite(msg.ttl) ? Math.max(0, msg.ttl) : chatTtlSec;
      const hasValidId = /^[a-f0-9]{16}$/i.test(msg.id);
      const fileId = hasValidId
        ? msg.id.toLowerCase()
        : toHex(crypto.getRandomValues(new Uint8Array(8)));
      // già ricevuto: la conferma si era persa e il contatto lo ha rimandato
      if (hasValidId && $('chat-log').querySelector(`[data-msg-id="${fileId}"][data-msg-out="0"]`)) {
        sendEncryptedPayload(JSON.stringify({ k: 'ack', id: fileId })).catch(() => {});
        return;
      }
      const re = refFromWire(msg.re);
      addFileMsg({ name: rec.name, mime: rec.mime, bytes }, false, { id: fileId, ttlSec: ttl, re });
      if (hasValidId) {
        sendEncryptedPayload(JSON.stringify({ k: 'ack', id: fileId })).catch(() => {});
      }
      if (!ttl && bytes.length <= MAX_HISTORY_FILE_BYTES) {
        persistChatEntry(activeConn?.peerFingerprint, {
          id: fileId, t: 'f', out: false, ts: Date.now(),
          name: rec.name, mime: rec.mime, size: bytes.length, b64: toB64(bytes), ...(re ? { re } : {}),
        });
      }
      return;
    }
  }
  addChatMsg(pt, false, { ttlSec: chatTtlSec });
}

function onChannelMessage(ev) {
  if (!activeConn?.session) return;
  const channel = ev.target;
  let data;
  try { data = JSON.parse(ev.data); } catch { return; }
  // C-5: il controllo `bye` in chiaro NON è più accettato: viaggia solo dentro AES-GCM
  if (data?.t !== 'msg' || typeof data.n !== 'number' || typeof data.ct !== 'string') return;
  let ct;
  try { ct = fromB64(data.ct); } catch { addSystemMsg(t('chat.tamperMsg')); return; }
  const session = activeConn.session;
  decryptMessage(session, { n: data.n, ct, dh: data.dh, pn: data.pn })
    .then((pt) => { if (activeConn?.session === session) handleDecryptedMessage(pt, channel); })
    .catch((err) => {
      if (activeConn?.session !== session) return;
      if (/troppi frame manomessi/i.test(err?.message || '')) {
        addSystemMsg(t('chat.tamperStop'));
        onPeerGone(channel);
      } else {
        addSystemMsg(t('chat.tamperMsg'));
      }
    });
}

function toB64(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
function fromB64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/* ---------- navigazione ---------- */

document.querySelectorAll('.btn-back').forEach((b) => {
  b.addEventListener('click', () => {
    const target = b.dataset.target;
    if (target === 'screen-chat' && !activeConn?.channel && !activeConn?.calling && !activeConn?.idle) {
      toast(t('chat.noneActive'));
      return;
    }
    showScreen(target);
  });
});

async function closeActiveChatAndLeave() {
  chatSearch.close();
  stopLocalTyping(false);
  stopVoiceRecording(true);
  endVoiceCall(true);
  closeAttachMenu();
  if (activeConn?.calling) {
    const fp = activeConn.peerFingerprint;
    const queuedCount = (fp ? pendingOutbox.get(fp)?.length : 0) || 0;
    if (callTransport) { try { callTransport.close(); } catch {} callTransport = null; }
    callKick = null;
    teardownConnection();
    restartRinging();
    showContacts();
    if (queuedCount > 0) toast(t('call.bgCancelledQueued', { n: queuedCount }), 5000);
    return;
  }
  if (activeConn?.idle && activeConn.fromList) {
    teardownConnection();
    showContacts();
    return;
  }
  if (activeConn?.channel && !activeConn.gone && activeConn.channel.readyState === 'open') {
    touchContact(activeConn.peerFingerprint);
    try {
      await sendEncryptedPayload(JSON.stringify({ k: 'bye' }));
      await new Promise((r) => setTimeout(r, 30));
    } catch { /* best effort */ }
  }
  if (activeConn?.channel) { try { activeConn.channel.close(); } catch {} }
  teardownConnection();
  restartRinging();
  showScreen('screen-home');
  maybeAskHomeView();
}

$('btn-chat-back').addEventListener('click', () => { closeActiveChatAndLeave(); });

/** true se nelle voci avanzate c'è qualcosa di diverso dal predefinito. */
function hasAdvancedSettings() {
  const push = loadPushConfig();
  return !useStun() || useRelayOnly() || useTorMode() || getTransportMode() !== 'mqtt'
    || Boolean(getRelayUrl() || localStorage.getItem(ICE_KEY) || push.adminSecret)
    || Boolean(push.url && push.url !== DEFAULT_PUSH_URL);
}

$('btn-settings').addEventListener('click', () => {
  $('settings-alias').textContent = identity.alias;
  $('settings-fingerprint').textContent = identity.fingerprint;
  $('settings-ecdh').textContent = toHex(identity.ecdhPubRaw);
  $('select-transport').value = getTransportMode();
  $('input-relay-url').value = localStorage.getItem(RELAY_KEY) || '';
  $('input-ice-servers').value = localStorage.getItem(ICE_KEY) || '';
  if ($('toggle-relay-only')) $('toggle-relay-only').checked = useRelayOnly();
  if ($('toggle-tor-mode')) {
    $('toggle-tor-mode').checked = useTorMode();
    $('toggle-tor-mode').disabled = !isWebRtcAvailable();
  }
  if ($('tor-mode-auto')) $('tor-mode-auto').hidden = isWebRtcAvailable();
  if ($('toggle-history')) $('toggle-history').checked = isHistoryEnabled();
  $('toggle-ring').checked = ringEnabled();
  if ($('toggle-ringtone')) $('toggle-ringtone').checked = ringtoneEnabled();
  $('select-home-view').value = homeView();
  refreshNotifyState();
  refreshPushUI();
  refreshLockUI();
  probeRelay($('input-relay-url').value.trim());
  computeAppIntegrity().then((h) => {
    $('settings-integrity').textContent = h ? t('settings.integrity', { h }) : t('settings.integrityOffline');
  });
  // chiuse di norma, ma mai nascondere una scelta fatta (es. un relay che non risponde)
  $('settings-advanced').open = hasAdvancedSettings();
  showScreen('screen-settings');
});

$('select-transport').addEventListener('change', () => {
  localStorage.setItem(TRANSPORT_KEY, $('select-transport').value);
  refreshModePill();
  restartRinging();
});

$('input-ice-servers').addEventListener('change', () => {
  const raw = $('input-ice-servers').value.trim();
  if (!raw) { localStorage.removeItem(ICE_KEY); toast(t('settings.iceCleared')); return; }
  localStorage.setItem(ICE_KEY, raw);
  if (!getCustomIceServers()) {
    localStorage.removeItem(ICE_KEY);
    toast(t('settings.iceBad'), 5000);
  } else {
    toast(t('settings.iceSaved'));
  }
});

$('input-relay-url').addEventListener('change', async () => {
  const raw = $('input-relay-url').value.trim();
  if (raw && !normalizeRelayUrl(raw)) {
    await probeRelay(raw);
    $('input-relay-url').value = localStorage.getItem(RELAY_KEY) || '';
    toast(t('settings.relayBadToast'), 6000);
    return;
  }
  localStorage.setItem(RELAY_KEY, raw);
  refreshModePill();
  await probeRelay(raw);
  restartRinging();
});

/* ---------- menu chat ---------- */

function openMenu() {
  $('menu-sheet').hidden = false;
  $('menu-backdrop').hidden = false;
}
function closeMenu() {
  $('menu-sheet').hidden = true;
  $('menu-backdrop').hidden = true;
}

$('btn-chat-menu').addEventListener('click', openMenu);
$('menu-cancel').addEventListener('click', closeMenu);
$('menu-backdrop').addEventListener('click', closeMenu);
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !$('menu-sheet').hidden) closeMenu();
});

$('menu-verify').addEventListener('click', () => {
  closeMenu();
  showScreen('screen-verify');
});
$('btn-verify').addEventListener('click', () => showScreen('screen-verify'));
$('btn-verify-confirm').addEventListener('click', () => {
  if (!activeConn?.peerFingerprint) { showScreen('screen-home'); return; }
  const list = loadContacts();
  const c = list.find((x) => x.fingerprint === activeConn.peerFingerprint);
  if (c) {
    c.verified = true;
    saveContacts(list);
    toast(t('verify.savedToast'));
  } else {
    toast(t('verify.tempToast'), 5000);
  }
  document.querySelector('.shield').classList.add('verified');
  $('chat-warn').hidden = true;
  refreshChatHeaderStatus();
  refreshVerifyState();
  showScreen('screen-chat');
});
$('menu-ttl').addEventListener('click', async () => {
  closeMenu();
  const steps = [0, 30, 300, 3600];
  const next = steps[(steps.indexOf(chatTtlSec) + 1) % steps.length];
  chatTtlSec = next;
  $('menu-ttl').textContent = t('chat.ttlMenu', { val: next ? next + 's' : 'Off' });
  addSystemMsg(next ? t('chat.ttlSet', { sec: next }) : t('chat.ttlOff'));
  try { await sendEncryptedPayload(JSON.stringify({ k: 'ttl', sec: next })); } catch {}
});
$('menu-disconnect').addEventListener('click', async () => {
  closeMenu();
  if (!(await confirmModal(t('chat.closeConfirm'), { danger: true }))) return;
  await closeActiveChatAndLeave();
});
$('menu-wipe-chat').addEventListener('click', () => {
  closeMenu();
  sessionHistoryBuf = [];
  clearLogElements($('chat-log'));
  addSystemMsg(t('chat.wiped'));
  if (activeConn?.peerFingerprint && isSavedContactFp(activeConn.peerFingerprint)) {
    clearContactHistory(activeConn.peerFingerprint).catch(() => {});
    setOutbox(activeConn.peerFingerprint, []);
    refreshChatOffer();
  }
});

/* ---------- contatti salvati ---------- */
function loadContacts() {
  if (!isLockEnabled()) {
    try {
      contactsCache = normalizeContactsList(JSON.parse(localStorage.getItem(CONTACTS_KEY) || '[]'));
      return contactsCache;
    } catch { return []; }
  }
  return contactsCache;
}
function saveContacts(list) {
  contactsCache = normalizeContactsList(list);
  saveVaultContacts(contactsCache).catch(() => {});
}
function saveContact({ alias, fingerprint, pk, ecdhPub, wake, wakeCapHash }, { quiet = false } = {}) {
  if (!alias || !fingerprint) return;
  const list = loadContacts();
  const prev = list.find((x) => x.fingerprint === fingerprint) || {};
  const pkHex = typeof pk === 'string' ? pk : (pk instanceof Uint8Array ? toHex(pk) : null);
  const newEcdh = ecdhPub || prev.ecdhPub || null;
  const filtered = list.filter((x) => x.fingerprint !== fingerprint);
  filtered.unshift({
    alias,
    fingerprint,
    pk: pkHex || prev.pk || null,
    ecdhPub: newEcdh,
    wake: wake ?? prev.wake,
    wakeCapHash: wakeCapHash ?? prev.wakeCapHash,
    verified: prev.verified === true,
    savedAt: prev.savedAt || Date.now(),
    useCount: prev.useCount || 1,
    lastUsedAt: prev.lastUsedAt || prev.savedAt || Date.now(),
  });
  saveContacts(filtered);
  if (!quiet) toast(t('contacts.saved'));
  if (!prev.fingerprint || prev.ecdhPub !== newEcdh) {
    restartRinging();
    syncPush();
  }
}
const HANDSET_SVG = [
  ['path', { d: 'M22 16.92v3a2 2 0 0 1-2.18 2 19.79 19.79 0 0 1-8.63-3.07 19.5 19.5 0 0 1-6-6 19.79 19.79 0 0 1-3.07-8.67A2 2 0 0 1 4.11 2h3a2 2 0 0 1 2 1.72 12.84 12.84 0 0 0 .7 2.81 2 2 0 0 1-.45 2.11L8.09 9.91a16 16 0 0 0 6 6l1.27-1.27a2 2 0 0 1 2.11-.45 12.84 12.84 0 0 0 2.81.7A2 2 0 0 1 22 16.92z' }],
];
const TRASH_SVG = [
  ['polyline', { points: '3 6 5 6 21 6' }],
  ['path', { d: 'M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6' }],
  ['path', { d: 'M10 11v6' }],
  ['path', { d: 'M14 11v6' }],
  ['path', { d: 'M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2' }],
];
function makeSvgIcon(specs, cls = 'uc-ico uc-ico-md') {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('class', cls);
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  for (const [tag, attrs] of specs) {
    const el = document.createElementNS(ns, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    svg.appendChild(el);
  }
  return svg;
}

const CONTACT_SORTS = new Set(['last', 'recent', 'frequent', 'alpha']);

function getContactsSort() {
  try {
    const m = localStorage.getItem(CONTACTS_SORT_KEY);
    if (CONTACT_SORTS.has(m)) return m;
  } catch { /* storage bloccato */ }
  return homeView() === 'chat' ? 'last' : 'recent';
}

function sortContacts(list, mode) {
  const arr = [...list];
  if (mode === 'alpha') {
    arr.sort((a, b) => a.alias.localeCompare(b.alias, undefined, { sensitivity: 'base' }));
    return arr;
  }
  if (mode === 'frequent') {
    arr.sort((a, b) => ((Number(b.useCount) || 0) - (Number(a.useCount) || 0))
      || ((Number(b.lastUsedAt) || Number(b.savedAt) || 0) - (Number(a.lastUsedAt) || Number(a.savedAt) || 0))
      || a.alias.localeCompare(b.alias, undefined, { sensitivity: 'base' }));
    return arr;
  }
  const stamp = mode === 'last' ? lastContactAt : (c) => Number(c.savedAt) || 0;
  arr.sort((a, b) => stamp(b) - stamp(a));
  return arr;
}

function bumpContactUsage(fingerprint) {
  if (!fingerprint) return;
  const list = loadContacts();
  const c = list.find((x) => x.fingerprint === fingerprint);
  if (!c) return;
  c.useCount = (Number(c.useCount) || 0) + 1;
  c.lastUsedAt = Date.now();
  saveContacts(list);
}

/** Ultimo contatto avuto: serve all'elenco delle chat. */
function touchContact(fingerprint) {
  const list = loadContacts();
  const c = list.find((x) => x.fingerprint === fingerprint);
  if (!c) return;
  c.lastUsedAt = Date.now();
  saveContacts(list);
}

/** Il contatto salvato con quell'impronta, se può essere richiamato senza QR. */
function callableContact(fingerprint) {
  return loadContacts().find((c) => c.fingerprint === fingerprint && c.ecdhPub) || null;
}

function removeContact(c) {
  saveContacts(loadContacts().filter((x) => x.fingerprint !== c.fingerprint));
  clearContactHistory(c.fingerprint).catch(() => {});
  setOutbox(c.fingerprint, []);
  unregisterContactPush({ identity, contact: c }).catch(() => {});
  if (c.wakeCapHash) {
    const cfg = loadPushConfig();
    if (cfg.url) revokeCapability({ url: cfg.url, adminSecret: cfg.adminSecret, hash: c.wakeCapHash }).catch(() => {});
  }
  syncPush();
  renderContacts();
  restartRinging();
}

function createLogSearch({ btnId, barId, inputId, countId, prevId, nextId, closeId, logId }) {
  const btn = $(btnId);
  const bar = $(barId);
  const input = $(inputId);
  const countEl = $(countId);
  const prevBtn = $(prevId);
  const nextBtn = $(nextId);
  const closeBtn = $(closeId);
  const logEl = $(logId);

  let matches = [];
  let idx = -1;

  const extractMsgText = (el) => {
    let out = '';
    for (const node of el.childNodes) {
      if (node.nodeType === 1 && (node.classList?.contains('meta') || node.classList?.contains('msg-quote'))) continue;
      out += node.textContent || '';
    }
    return out;
  };

  const clearMarks = () => {
    for (const m of matches) m.classList.remove('msg-match', 'msg-match-active');
    matches = [];
    idx = -1;
  };

  const updateUi = () => {
    const q = (input?.value || '').trim();
    if (countEl) {
      countEl.textContent = matches.length ? `${idx + 1}/${matches.length}` : (q ? '0/0' : '');
    }
    if (prevBtn) prevBtn.disabled = matches.length < 2;
    if (nextBtn) nextBtn.disabled = matches.length < 2;
  };

  const focusMatch = (newIdx) => {
    if (!matches.length) { updateUi(); return; }
    if (idx >= 0 && matches[idx]) matches[idx].classList.remove('msg-match-active');
    idx = ((newIdx % matches.length) + matches.length) % matches.length;
    const target = matches[idx];
    target.classList.add('msg-match-active');
    target.scrollIntoView({ behavior: 'smooth', block: 'center' });
    updateUi();
  };

  const run = (jumpToLatest = true) => {
    const prevEl = idx >= 0 ? matches[idx] : null;
    clearMarks();
    const q = (input?.value || '').trim().toLowerCase();
    if (q && logEl) {
      for (const el of logEl.querySelectorAll('.msg:not(.system)')) {
        if (extractMsgText(el).toLowerCase().includes(q)) {
          el.classList.add('msg-match');
          matches.push(el);
        }
      }
    }
    if (matches.length) {
      const kept = prevEl ? matches.indexOf(prevEl) : -1;
      focusMatch(jumpToLatest || kept === -1 ? matches.length - 1 : kept);
    } else {
      updateUi();
    }
  };

  const step = (delta) => {
    if (!matches.length) return;
    focusMatch(idx + delta);
  };

  const close = () => {
    if (bar) bar.hidden = true;
    if (input) input.value = '';
    clearMarks();
    updateUi();
  };

  const open = () => {
    if (!bar) return;
    bar.hidden = false;
    input?.focus();
    input?.select?.();
    if (input?.value.trim()) run(true);
    else updateUi();
  };

  btn?.addEventListener('click', () => { if (bar?.hidden) open(); else close(); });
  input?.addEventListener('input', () => run(true));
  input?.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { e.preventDefault(); close(); }
    else if (e.key === 'Enter') { e.preventDefault(); step(e.shiftKey ? -1 : 1); }
  });
  prevBtn?.addEventListener('click', () => step(-1));
  nextBtn?.addEventListener('click', () => step(1));
  closeBtn?.addEventListener('click', close);

  return {
    open,
    close,
    refresh() {
      if (bar && !bar.hidden && input?.value.trim()) run(false);
    },
  };
}

const chatSearch = createLogSearch({
  btnId: 'btn-chat-search', barId: 'chat-search-bar', inputId: 'input-chat-search',
  countId: 'chat-search-count', prevId: 'btn-chat-search-prev', nextId: 'btn-chat-search-next',
  closeId: 'btn-chat-search-close', logId: 'chat-log',
});
const historySearch = createLogSearch({
  btnId: 'btn-history-search', barId: 'history-search-bar', inputId: 'input-history-search',
  countId: 'history-search-count', prevId: 'btn-history-search-prev', nextId: 'btn-history-search-next',
  closeId: 'btn-history-search-close', logId: 'history-log',
});

/* ---------- pagina principale: visualizzazione Classica o Chat ---------- */

const HOME_SEARCH_FROM = 6;   // con pochi contatti ricerca e ordinamento sono solo ingombro

function homeView() {
  try { return localStorage.getItem(HOME_VIEW_KEY) === 'chat' ? 'chat' : 'classic'; } catch { return 'classic'; }
}
function setHomeView(view) {
  try { localStorage.setItem(HOME_VIEW_KEY, view === 'chat' ? 'chat' : 'classic'); } catch { /* storage bloccato */ }
  $('select-home-view').value = homeView();
  renderHome();
}
$('select-home-view').addEventListener('change', () => setHomeView($('select-home-view').value));

let askingHomeView = false;

/** Una volta sola, dal primo contatto salvato in poi: dove vuoi vedere le chat? */
function maybeAskHomeView() {
  if (navigator.webdriver || askingHomeView) return;
  const mustAsk = () => {
    try { return localStorage.getItem(HOME_VIEW_KEY) === null && loadContacts().length > 0; } catch { return false; }
  };
  if (!mustAsk()) return;
  setTimeout(async () => {
    if (askingHomeView || !mustAsk() || !$('uc-modal').hidden || !$('screen-home').classList.contains('active')) return;
    askingHomeView = true;
    try {
      const yes = await confirmModal(t('home.askBody'), {
        title: t('home.askTitle'), okText: t('home.askYes'), cancelText: t('home.askNo'),
      });
      // chiusa da altro (blocco, invito in arrivo): non è una risposta
      if ($('screen-home').classList.contains('active')) setHomeView(yes ? 'chat' : 'classic');
    } finally { askingHomeView = false; }
  }, 450);
}

function lastContactAt(c) { return Number(c.lastUsedAt) || Number(c.savedAt) || 0; }

function formatLastContact(ms) {
  if (!ms) return '';
  const loc = getLang() === 'it' ? 'it-IT' : 'en-GB';
  const d = new Date(ms);
  const time = d.toLocaleTimeString(loc, { hour: '2-digit', minute: '2-digit' });
  const midnight = new Date();
  midnight.setHours(0, 0, 0, 0);
  const dayStart = new Date(d);
  dayStart.setHours(0, 0, 0, 0);
  const days = Math.round((midnight - dayStart) / 86400000);
  if (days <= 0) return t('home.today', { time });
  if (days === 1) return t('home.yesterday', { time });
  if (days < 7) {
    const wd = d.toLocaleDateString(loc, { weekday: 'long' });
    return wd[0].toUpperCase() + wd.slice(1) + ', ' + time;
  }
  const sameYear = d.getFullYear() === midnight.getFullYear();
  return d.toLocaleDateString(loc, { day: 'numeric', month: 'long', ...(sameYear ? {} : { year: 'numeric' }) });
}

function renderHome() {
  const chat = homeView() === 'chat';
  $('screen-home').classList.toggle('view-chat', chat);
  $('home-chats').hidden = !chat;
  const ul = $('home-chats-list');
  ul.textContent = '';
  if (!chat || !identity) return;
  const list = loadContacts();
  const canFilter = list.length >= HOME_SEARCH_FROM;
  if (!canFilter) $('input-home-search').value = '';
  const q = $('input-home-search').value.trim().toLowerCase();
  const shown = sortContacts(q ? list.filter((c) => c.alias.toLowerCase().includes(q)) : list, getContactsSort());
  $('home-chats-title').textContent = t('contacts.title') + (list.length ? ' (' + list.length + ')' : '');
  $('home-chats-toolbar').hidden = !canFilter;
  $('select-home-sort').value = getContactsSort();
  $('home-chats-empty').hidden = list.length > 0;
  $('home-chats-no-match').hidden = !list.length || shown.length > 0;
  for (const c of shown) ul.appendChild(homeChatRow(c));
}

function homeChatRow(c) {
  const li = document.createElement('li');
  li.className = 'chat-row';
  const open = document.createElement('button');
  open.type = 'button';
  open.className = 'chat-row-open';
  const avatar = document.createElement('span');
  avatar.className = 'chat-row-avatar';
  avatar.setAttribute('aria-hidden', 'true');
  avatar.textContent = ([...c.alias][0] || '?').toUpperCase();
  const info = document.createElement('span');
  info.className = 'chat-row-info';
  const name = document.createElement('span');
  name.className = 'chat-row-name';
  name.textContent = c.alias;
  if (c.verified) {
    const ok = document.createElement('span');
    ok.className = 'chat-row-verified';
    ok.textContent = ' ✓';
    ok.title = t('contacts.verifiedBadge');
    name.appendChild(ok);
  }
  const sub = document.createElement('span');
  sub.className = 'chat-row-sub';
  const n = pendingOutbox.get(c.fingerprint)?.length || 0;
  sub.textContent = (n ? '⏳ ' + n + ' · ' : '') + formatLastContact(lastContactAt(c));
  if (n) sub.title = t('home.pendingTitle', { n });
  info.append(name, sub);
  open.append(avatar, info);
  open.onclick = () => openContactChat(c);

  const call = document.createElement('button');
  call.type = 'button';
  call.className = 'chat-row-btn';
  call.disabled = !c.ecdhPub;
  const callLabel = t(c.ecdhPub ? 'contacts.voiceCallTitle' : 'contacts.connectNoKeyTitle');
  call.title = callLabel;
  call.setAttribute('aria-label', callLabel + ': ' + c.alias);
  call.appendChild(makeSvgIcon(HANDSET_SVG));
  call.onclick = () => callContactByVoice(c);

  const more = document.createElement('button');
  more.type = 'button';
  more.className = 'chat-row-btn chat-row-more';
  more.setAttribute('aria-label', t('nav.menu') + ': ' + c.alias);
  more.textContent = '⋯';
  more.onclick = () => openContactSheet(c);
  li.append(open, call, more);
  return li;
}

let sheetContact = null;
function openContactSheet(c) {
  sheetContact = c;
  $('contact-sheet-name').textContent = c.alias;
  $('contact-sheet-fp').textContent = t('home.fpLabel', { fp: formatFingerprint(c.fingerprint) });
  $('contact-sheet').hidden = false;
  $('menu-backdrop').hidden = false;
}
function closeContactSheet() {
  if ($('contact-sheet').hidden) return;
  sheetContact = null;
  $('contact-sheet').hidden = true;
  $('menu-backdrop').hidden = true;
}
$('contact-sheet-cancel').addEventListener('click', closeContactSheet);
$('menu-backdrop').addEventListener('click', closeContactSheet);
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeContactSheet(); });
$('contact-sheet-clear').addEventListener('click', async () => {
  const c = sheetContact;
  closeContactSheet();
  if (!c || !(await confirmModal(t('contacts.clearChatConfirm', { alias: c.alias }), { danger: true }))) return;
  await clearContactHistory(c.fingerprint);
  setOutbox(c.fingerprint, []);
  toast(t('history.cleared'));
  renderContacts();
});
$('contact-sheet-remove').addEventListener('click', async () => {
  const c = sheetContact;
  closeContactSheet();
  if (!c || !(await confirmModal(t('contacts.removeConfirm', { alias: c.alias }), { danger: true, okText: t('contacts.remove') }))) return;
  removeContact(c);
});

/** Aggiorna entrambi gli elenchi: la pagina Contatti e, se scelta, la Home "Chat". */
function renderContacts() {
  renderHome();
  renderContactsPage();
}

function renderContactsPage() {
  const seq = ++contactsRenderSeq;
  const list = loadContacts();
  const empty = $('contacts-empty');
  const noMatch = $('contacts-no-match');
  const toolbar = $('contacts-toolbar');
  const searchInput = $('input-contacts-search');
  const clearBtn = $('btn-contacts-search-clear');
  const sortSel = $('select-contacts-sort');
  const ul = $('contacts-list');
  const hint = $('contacts-hint');
  ul.textContent = '';
  if (!list.length) {
    empty.hidden = false;
    if (noMatch) noMatch.hidden = true;
    if (toolbar) toolbar.hidden = true;
    if (searchInput) searchInput.value = '';
    if (clearBtn) clearBtn.hidden = true;
    if (hint) hint.hidden = true;
    return;
  }
  empty.hidden = true;
  if (toolbar) toolbar.hidden = false;
  const sortMode = getContactsSort();
  if (sortSel) sortSel.value = sortMode;
  const q = (searchInput?.value || '').trim().toLowerCase();
  if (clearBtn) clearBtn.hidden = !q;
  const filtered = q
    ? list.filter((c) => c.alias.toLowerCase().includes(q) || c.fingerprint.toLowerCase().includes(q))
    : list;
  const sorted = sortContacts(filtered, sortMode);
  if (noMatch) noMatch.hidden = sorted.length > 0;
  if (hint) {
    hint.hidden = sorted.length === 0;
    hint.textContent = t('contacts.hint');
  }
  for (const c of sorted) {
    const li = document.createElement('li');
    li.className = 'contact-item';
    const header = document.createElement('div');
    header.className = 'contact-header';
    const name = document.createElement('div');
    name.className = 'name';
    name.textContent = c.alias + (c.verified ? ' ✓' : '');
    if (c.verified) name.title = t('contacts.verifiedBadge');
    const rev = document.createElement('button');
    rev.type = 'button';
    rev.className = 'contact-history-btn';
    rev.textContent = '↺';
    rev.disabled = true;
    rev.setAttribute('aria-label', t('history.btnEmpty'));
    rev.title = t('history.btnEmpty');
    header.append(name, rev);
    const fp = document.createElement('div');
    fp.className = 'fp';
    fp.textContent = t('home.fpLabel', { fp: c.fingerprint.slice(0, 16) + '…' + c.fingerprint.slice(-16) });
    const actions = document.createElement('div');
    actions.className = 'contact-actions';
    const canCall = Boolean(c.ecdhPub);
    const open = document.createElement('button');
    open.type = 'button';
    open.className = 'btn btn-primary contact-connect';
    open.textContent = t('contacts.connect');
    open.title = canCall ? t('contacts.connectTitle') : t('contacts.connectNoKeyTitle');
    open.disabled = !canCall;
    open.onclick = () => openContactChat(c);
    const vcallBtn = document.createElement('button');
    vcallBtn.type = 'button';
    vcallBtn.className = 'btn btn-ghost contact-icon-btn contact-voice-btn';
    vcallBtn.disabled = !canCall;
    const voiceLbl = canCall ? t('contacts.voiceCallTitle') : t('contacts.connectNoKeyTitle');
    vcallBtn.title = voiceLbl;
    vcallBtn.setAttribute('aria-label', voiceLbl);
    vcallBtn.appendChild(makeSvgIcon(HANDSET_SVG));
    vcallBtn.onclick = () => callContactByVoice(c);
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'btn btn-ghost contact-icon-btn contact-del-btn';
    del.title = t('contacts.removeTitle');
    del.setAttribute('aria-label', t('contacts.removeTitle'));
    del.appendChild(makeSvgIcon(TRASH_SVG));
    del.onclick = async () => {
      if (!(await confirmModal(t('contacts.removeConfirm', { alias: c.alias }), { danger: true, okText: t('contacts.remove') }))) return;
      removeContact(c);
    };
    actions.append(open, vcallBtn, del);
    li.append(header, fp, actions);
    ul.appendChild(li);
    hasContactHistory(c.fingerprint).then((has) => {
      if (seq !== contactsRenderSeq || !rev.isConnected) return;
      rev.disabled = !has;
      rev.classList.toggle('has-history', has);
      const label = has ? t('history.btnTitle') : t('history.btnEmpty');
      rev.title = label;
      rev.setAttribute('aria-label', label);
      rev.onclick = has ? () => openContactHistory(c) : null;
    }).catch(() => {});
  }
}

async function openContactHistory(contact) {
  if (!contact?.fingerprint) return;
  historySearch.close();
  activeHistoryContact = contact;
  $('history-peer-name').textContent = contact.alias;
  $('history-peer-sub').textContent = t('history.sub');
  const log = $('history-log');
  clearLogElements(log);
  const callBtn = $('btn-history-call');
  if (callBtn) callBtn.disabled = !contact.ecdhPub;
  showScreen('screen-history');
  try {
    const entries = await loadContactHistory(contact.fingerprint);
    if (activeHistoryContact?.fingerprint !== contact.fingerprint) return;
    if (!entries.length) {
      addSystemMsg(t('history.empty', { alias: contact.alias }), log);
      return;
    }
    for (const entry of entries) {
      renderHistoryEntry(entry, { container: log, fp: contact.fingerprint, historyOnly: true, scroll: false });
    }
    log.scrollTop = log.scrollHeight;
  } catch {
    if (activeHistoryContact?.fingerprint === contact.fingerprint) {
      addSystemMsg(t('history.empty', { alias: contact.alias }), log);
    }
  }
}

$('btn-history-clear').addEventListener('click', async () => {
  const c = activeHistoryContact;
  if (!c) return;
  if (!(await confirmModal(t('history.clearConfirm', { alias: c.alias }), { danger: true }))) return;
  await clearContactHistory(c.fingerprint);
  clearLogElements($('history-log'));
  addSystemMsg(t('history.empty', { alias: c.alias }), $('history-log'));
  toast(t('history.cleared'));
  renderContacts();
});

$('btn-history-call').addEventListener('click', () => {
  const c = activeHistoryContact;
  if (c?.ecdhPub) startCall(c, { inChat: true });
  else showContacts();
});
$('btn-contacts').addEventListener('click', () => { renderContacts(); showScreen('screen-contacts'); });
if ($('input-contacts-search')) {
  $('input-contacts-search').addEventListener('input', () => renderContacts());
}
if ($('btn-contacts-search-clear')) {
  $('btn-contacts-search-clear').addEventListener('click', () => {
    if ($('input-contacts-search')) $('input-contacts-search').value = '';
    renderContacts();
    $('input-contacts-search')?.focus();
  });
}
for (const id of ['select-contacts-sort', 'select-home-sort']) {
  $(id).addEventListener('change', () => {
    try { localStorage.setItem(CONTACTS_SORT_KEY, $(id).value); } catch {}
    renderContacts();
  });
}
$('input-home-search').addEventListener('input', () => { renderHome(); $('home-chats-list').scrollTop = 0; });
$('menu-save-contact').addEventListener('click', () => {
  if (!activeConn?.peerAlias) return toast(t('contacts.noneActive'));
  closeMenu();
  const fp = activeConn.peerFingerprint;
  saveContact({
    alias: activeConn.peerAlias,
    fingerprint: fp,
    pk: activeConn.peerPubKey,
    ecdhPub: activeConn.peerEcdhPubHex,
    wake: activeConn.peerWake,
    wakeCapHash: activeConn.myWakeCapHash,
  });
  refreshChatContactButton();
  refreshChatOffer();
  if (fp && isHistoryEnabled() && sessionHistoryBuf.length) {
    const snapshot = sessionHistoryBuf.slice();
    (async () => {
      for (const entry of snapshot) await appendHistoryEntry(fp, entry);
    })().catch(() => {});
  }
});

/* ---------- relay rendezvous (opzionale, per i contatti salvati) ---------- */

const RELAY_KEY = 'urielchat-relay-v1';

/** URL del relay normalizzato, oppure '' se assente/non-HTTPS/WSS. */
function getRelayUrl() {
  return normalizeRelayUrl(localStorage.getItem(RELAY_KEY) || '');
}

function normalizeRelayUrl(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' && u.protocol !== 'wss:') return '';
    return u.origin + u.pathname.replace(/\/+$/, '');
  } catch {
    return '';
  }
}

async function probeRelay(raw) {
  const el = $('relay-state');
  if (!raw) {
    const m = getTransportMode();
    if (m !== 'nostr' && useTorMode()) {
      el.textContent = t('settings.relayStateTor443');
      return;
    }
    el.textContent = m === 'nostr' ? t('settings.relayStateNostr') : t('settings.relayStateBus');
    return;
  }
  let url;
  try { url = new URL(raw); } catch { el.textContent = t('settings.relayBadUrl'); return; }
  if (url.protocol !== 'https:' && url.protocol !== 'wss:') {
    el.textContent = t('settings.relayNeedHttps');
    return;
  }
  el.textContent = t('settings.relayChecking');
  try {
    const httpBase = url.origin.replace(/^wss:/i, 'https:') + url.pathname.replace(/\/+$/, '');
    const client = new RendezvousClient(httpBase);
    await client.createRoom();
    el.textContent = t('settings.relayOk');
  } catch (err) {
    el.textContent = t('settings.relayFail', { err: errMsg(err) });
  }
}

/* ---------- chat con un contatto salvato, anche non collegato ---------- */

function idleConn(contact, { fromList = false } = {}) {
  return {
    idle: true,        // chat aperta ma nessuna connessione né squillo in corso
    fromList,          // aperta dall'elenco: "indietro" torna lì
    calling: false,
    peerFingerprint: contact.fingerprint,
    peerAlias: contact.alias,
    peerPubKey: contact.pk || null,
    peerEcdhPubHex: contact.ecdhPub || null,
    pc: null,
    channel: null,
    session: null,
  };
}

/** Riporta la chat aperta allo stato "non collegato" senza toccare i messaggi a video. */
function resetChatToIdle(contact) {
  const fromList = Boolean(activeConn?.fromList);
  const canCall = Boolean(contact.ecdhPub);
  const staged = canCall && activeConn?.peerFingerprint === contact.fingerprint ? pendingAttachment?.prep : null;
  teardownConnection();
  activeConn = idleConn(contact, { fromList });
  if (staged) stagePreparedAttachment(staged);   // scelto ma non ancora inviato: resta pronto
  $('input-message').disabled = !canCall;
  $('btn-send').disabled = !canCall;
  $('btn-attach').disabled = !canCall;
  $('btn-voice-call').disabled = !canCall;
  refreshChatHeaderStatus();
  refreshChatOffer();
}

/**
 * Apre la conversazione IN SILENZIO: si rilegge e si può scrivere, ma il
 * contatto viene avvisato solo quando si invia un messaggio o si chiama.
 */
function openContactChat(contact) {
  if (!contact?.fingerprint) return;
  if (callTransport) { try { callTransport.close(); } catch { /* già chiuso */ } callTransport = null; }
  callKick = null;
  teardownConnection();
  ++flowSeq;   // un tentativo precedente che si sta chiudendo non deve toccare questa chat
  const fp = contact.fingerprint;
  chatTtlSec = 0;
  $('menu-ttl').textContent = t('chat.ttlMenu', { val: 'Off' });
  clearComposeRef();
  $('input-message').value = '';
  $('chat-peer-name').textContent = contact.alias;
  clearLogElements($('chat-log'));
  $('chat-warn').hidden = true;
  document.querySelector('.shield')?.classList.add('verified');
  endVoiceCall(false);
  activeConn = idleConn(contact, { fromList: true });
  resetChatToIdle(contact);
  refreshChatContactButton();
  showSafetyNumber(fp);
  refreshVerifyState();
  showScreen('screen-chat');
  autoResizeCompose();   // misura l'altezza: serve la schermata già visibile

  const historySlot = document.createElement('div');
  historySlot.className = 'history-slot';
  $('chat-log').appendChild(historySlot);
  const historyShown = loadContactHistory(fp).then((entries) => {
    if (activeConn?.peerFingerprint !== fp || !historySlot.isConnected) return;
    if (!entries.length) { historySlot.remove(); return; }
    for (const entry of entries) {
      renderHistoryEntry(entry, { container: historySlot, fp, scroll: false });
    }
    $('chat-log').scrollTop = $('chat-log').scrollHeight;
  }).catch(() => { historySlot.remove(); });

  const seq = ++chatOpenSeq;
  outboxReady.then(async () => {
    await Promise.all([historyShown, ...(pendingOutbox.get(fp) || []).map((item) => loadItemBytes(fp, item))]);
    if (seq !== chatOpenSeq || activeConn?.peerFingerprint !== fp) return;
    for (const item of pendingOutbox.get(fp) || []) {
      if (item.ed || !$('chat-log').querySelector(`[data-msg-id="${item.id}"]`)) renderOutboxItem(item, 'queued');
    }
    refreshChatOffer();
  });
}

/** Barra sopra il campo di testo: collegarsi, oppure salvare un contatto nuovo. */
function refreshChatOffer() {
  const bar = $('chat-offer');
  const c = activeConn;
  const saved = c?.peerFingerprint ? loadContacts().find((x) => x.fingerprint === c.peerFingerprint) : null;
  const canConnect = Boolean(c?.idle && saved?.ecdhPub);
  const canSave = Boolean(c?.session && !saved && !c.saveDismissed);
  bar.hidden = !(c?.idle || canSave);
  if (bar.hidden) return;
  $('btn-chat-connect').hidden = !canConnect;
  $('btn-chat-save').hidden = !canSave;
  $('btn-chat-save-no').hidden = !canSave;
  const n = pendingOutbox.get(c.peerFingerprint)?.length || 0;
  let key = 'chat.offerSave';
  if (c.idle) key = !canConnect ? 'call.needQr' : n === 1 ? 'chat.offerPendingOne' : n ? 'chat.offerPending' : 'chat.offerIdle';
  $('chat-offer-text').textContent = t(key, { alias: c.peerAlias, n });
}

$('btn-chat-connect').addEventListener('click', () => {
  const saved = callableContact(activeConn?.peerFingerprint);
  if (saved && activeConn.idle) startCall(saved, { inChat: true });
});
$('btn-chat-save').addEventListener('click', () => { $('menu-save-contact').click(); });
$('btn-chat-save-no').addEventListener('click', () => {
  if (activeConn) activeConn.saveDismissed = true;
  refreshChatOffer();
});

function callContactByVoice(contact, { inChat = false } = {}) {
  if (!contact) return;
  if (useTorMode() || !isWebRtcAvailable()) {
    toast(t('vcall.noTor'), 5000);
    return;
  }
  startCall(contact, { inChat, autoVoiceCall: true });
}

/** Elenco dei contatti. */
function showContacts() {
  renderContacts();
  showScreen(homeView() === 'chat' ? 'screen-home' : 'screen-contacts');
}

/* ---------- chiamata di un contatto salvato ---------- */

async function startCall(contact, { inChat = false, autoVoiceCall = false } = {}) {
  if (!contact?.ecdhPub) {
    toast(t('call.needQr'), 7000);
    return;
  }
  hideCallBanner();
  const alreadyOpen = inChat && activeConn?.idle && activeConn.peerFingerprint === contact.fingerprint;
  if (inChat && !alreadyOpen) openContactChat(contact);
  if (!inChat) teardownConnection();
  pendingAutoVoiceCallFp = autoVoiceCall ? contact.fingerprint : null;
  if (callTransport) { try { callTransport.close(); } catch { /* già chiuso */ } callTransport = null; }
  const attempt = ++flowSeq;

  if (inChat) {
    activeConn = { ...activeConn, idle: false, calling: true };
    $('btn-voice-call').disabled = true;
    setConnStatus('warn', t('call.callingBgPrep'));
    addSystemMsg(t('call.callingBgSys', { alias: contact.alias }));
    refreshChatOffer();
  } else {
    $('call-peer-name').textContent = contact.alias;
    setStatus($('call-status'), t('call.prep'));
    showScreen('screen-call');
  }
  wakeContactBestEffort(contact);

  const transport = createEffectiveRendezvousTransport();
  callTransport = transport;
  answerWatch.start(contact.fingerprint);

  try {
    if (!inChat) setStatus($('call-status'), t('call.connecting'));
    await transport.ready();

    const torOn = useTorMode();
    const ready = await reachContact({
      transport,
      identity,
      contact,
      useStun: useStun(),
      iceServers: torOn ? null : await resolveIceServers(),
      relayOnly: useRelayOnly(),
      wssOnly: torOn,
      wssTransportFactory: createWssChatTransport,
      timeoutMs: CALL_TIMEOUT_MS,
      onPc: (pc) => { if (callTransport === transport) activeConn = { ...(activeConn || {}), pc }; },
      shouldAbort: () => callTransport !== transport,
      registerRepublish: (fn) => { if (callTransport === transport) callKick = fn; },
      onStatus: (s) => {
        if (callTransport !== transport) return;
        if (inChat) setConnStatus('warn', t('call.callingBgWait', { s }));
        else setStatus($('call-status'), t('call.waiting', { alias: contact.alias, s }));
      },
    });

    if (callTransport !== transport) return;
    if (ready.peerFingerprint !== contact.fingerprint) {
      throw new Error(t('call.mismatch', { alias: ready.peerAlias }));
    }
    finishConnection(ready);
  } catch (err) {
    if (callTransport === transport) {
      const msg = errMsg(err);
      const hint = /timeout|connessione|broker|raggiungono/i.test(msg) && !useStun()
        ? t('call.stunHint')
        : '';
      if (inChat) {
        // la chat resta aperta: quello che è in attesa partirà al prossimo collegamento
        const expired = /timeout/i.test(msg);
        addSystemMsg(expired ? t('call.bgExpired', { alias: contact.alias }) + hint : '✗ ' + msg + hint);
        if (!expired) toast(msg + hint, 8000);
        resetChatToIdle(contact);
      } else {
        setStatus($('call-status'), '✗ ' + msg + hint);
        toast(msg + hint, 8000);
        if (attempt === flowSeq) teardownConnection();
      }
    } else if (attempt === flowSeq) {
      teardownConnection();
    }
  } finally {
    try { transport.close(); } catch { /* già chiuso */ }
    if (callTransport === transport) { callKick = null; callTransport = null; answerWatch.stop(); }
  }
}

function cancelCall() {
  pendingAutoVoiceCallFp = null;
  if (callTransport) { callTransport.close(); callTransport = null; }
  callKick = null;
  teardownConnection();
  setStatus($('call-status'), '');
  showContacts();
}

$('btn-call-back').addEventListener('click', cancelCall);
$('btn-call-cancel').addEventListener('click', cancelCall);

/* ---------- squillo dei contatti salvati ---------- */

const RING_KEY = 'urielchat-ring-v1';

function ringEnabled() { return (localStorage.getItem(RING_KEY) || '1') !== '0'; }

async function notifySystem(title, body, tag, data = {}) {
  if (!('Notification' in window) || Notification.permission !== 'granted') return false;
  const options = {
    body, tag, data,
    icon: './icons/icon-192.png',
    badge: './icons/icon-192.png',
  };
  try {
    const reg = navigator.serviceWorker
      ? await Promise.race([
        navigator.serviceWorker.ready,
        new Promise((r) => setTimeout(() => r(null), 3000)),
      ])
      : null;
    if (reg?.showNotification) { await reg.showNotification(title, options); return true; }
    new Notification(title, options);
    return true;
  } catch {
    return false;
  }
}

function showCallBanner(contact) {
  pendingRingContact = contact;
  $('call-banner-text').textContent = t('ring.banner', { alias: contact.alias });
  $('call-banner').hidden = false;
  clearTimeout(bannerTimer);
  bannerTimer = setTimeout(hideCallBanner, BANNER_MS);
  if (document.hidden) {
    notifySystem('UrielChat — ' + contact.alias, t('ring.notifyBody'),
      'urielchat-call-' + contact.fingerprint.slice(0, 12), { url: './' });
  }
}

function hideCallBanner() {
  clearTimeout(bannerTimer);
  $('call-banner').hidden = true;
  pendingRingContact = null;
}

function stopRinging() {
  ++ringSeq;
  ringStarting = false;
  if (ringListener) { ringListener.stop(); ringListener = null; }
  if (ringTransport) { try { ringTransport.close(); } catch { /* già chiuso */ } ringTransport = null; }
}

function ringHealthy() {
  if (ringStarting) return true;
  if (!ringListener || ringListener.size === 0 || !ringTransport) return false;
  if (typeof ringTransport.aliveClients === 'function') return ringTransport.aliveClients() > 0;
  if (typeof ringTransport.isHealthy === 'function') return ringTransport.isHealthy();
  return true;
}

function repairRinging() {
  if (!identity || !ringEnabled() || !isVaultUnlocked()) return;
  if (!loadContacts().some((c) => c.ecdhPub)) return;
  if (ringHealthy()) {
    // canale sano, ma le stanze cambiano ogni ora: vanno seguite
    if (!ringStarting) ringListener?.refreshEpoch().catch(() => { /* si riprova al prossimo giro */ });
    return;
  }
  restartRinging();
}

document.addEventListener('visibilitychange', () => {
  if (activeConn?.session && !activeConn.gone && activeConn.channel?.readyState === 'open') {
    if (document.hidden) stopLocalTyping(true);
    sendEncryptedPayload(JSON.stringify({ k: 'away', on: Boolean(document.hidden) })).catch(() => {});
  }
  if (document.hidden) {
    hiddenAt = Date.now();
    return;
  }
  const bgElapsed = hiddenAt ? Date.now() - hiddenAt : 0;
  hiddenAt = 0;
  if (checkAutoLock(Math.max(Date.now() - lastActivityAt, bgElapsed))) return;
  lastActivityAt = Date.now();
  if (callKick) { try { callKick(); } catch { /* best effort */ } }
  repairRinging();
  if (!activeConn?.session && !activeConn?.pending) {
    swReg?.update?.().catch(() => {});
  }
});
window.addEventListener('pageshow', (e) => {
  if (!e.persisted) return;
  syncChatViewport();
  repairRinging();
});
window.addEventListener('online', () => {
  if (callKick) { try { callKick(); } catch { /* best effort */ } }
  repairRinging();
});
window.addEventListener('focus', repairRinging);

function startRingWatchdog() {
  if (ringWatchdog) return;
  ringWatchdog = setInterval(repairRinging, 15000);
  if (typeof ringWatchdog?.unref === 'function') ringWatchdog.unref();
}

/** Avvia (o riavvia) l'ascolto delle chiamate dei contatti salvati (protetto da race M-1). */
async function startRinging() {
  stopRinging();
  const seq = ringSeq;
  startRingWatchdog();
  if (!identity || !ringEnabled() || !isVaultUnlocked()) return;
  const contacts = loadContacts();
  if (!contacts.some((c) => c.ecdhPub)) return;
  ringStarting = true;
  const transport = createEffectiveRendezvousTransport();
  const listener = new RingListener({
    transport,
    identity,
    onCall: (contact) => {
      if (callTransport) answerWatch.ring(contact.fingerprint);
      if (callTransport) return;
      if (activeConn?.channel && !activeConn.gone && activeConn.channel.readyState === 'open') return;
      if ((ringIgnoredUntil.get(contact.fingerprint) || 0) > Date.now()) return;
      const saved = loadContacts().find((c) => c.fingerprint === contact.fingerprint) || contact;
      showCallBanner(saved);
    },
  });
  ringTransport = transport;
  ringListener = listener;
  try {
    await listener.setContacts(contacts);
    if (seq !== ringSeq) {
      listener.stop();
      try { transport.close(); } catch {}
    }
  } finally {
    if (seq === ringSeq) ringStarting = false;
  }
}

function restartRinging() {
  stopRinging();
  startRinging().catch(() => { /* rete assente: si riproverà */ });
}

$('btn-ring-answer').addEventListener('click', () => {
  const contact = pendingRingContact;
  hideCallBanner();
  if (!contact) return;
  // se la sua chat è già aperta si risponde lì, senza cambiare schermata
  const inChat = $('screen-chat').classList.contains('active')
    && Boolean(activeConn?.idle) && activeConn.peerFingerprint === contact.fingerprint;
  startCall(contact, { inChat });
});
$('btn-ring-ignore').addEventListener('click', () => {
  if (pendingRingContact) ringIgnoredUntil.set(pendingRingContact.fingerprint, Date.now() + IGNORE_MS);
  hideCallBanner();
});

async function refreshNotifyState() {
  const el = $('notify-state');
  if (!('Notification' in window)) {
    el.textContent = (isIosDevice() && !isStandalone())
      ? t('settings.notifyIosInstall')
      : t('settings.notifyUnsupported');
    return;
  }
  const stato = Notification.permission;
  if (stato === 'granted') el.textContent = t('settings.notifyGranted');
  else if (stato === 'denied') el.textContent = t('settings.notifyDenied');
  else el.textContent = t('settings.notifyDefault');
}

$('btn-notify-permission').addEventListener('click', async () => {
  if (!('Notification' in window)) {
    toast(t((isIosDevice() && !isStandalone()) ? 'settings.notifyIosInstall' : 'settings.notifyToastNo'), 6000);
    return;
  }
  try { await Notification.requestPermission(); } catch { /* negato */ }
  await refreshNotifyState();
  if (Notification.permission === 'granted') toast(t('settings.notifyToastOk'));
});

$('toggle-ring').addEventListener('change', () => {
  const on = $('toggle-ring').checked;
  localStorage.setItem(RING_KEY, on ? '1' : '0');
  if (on) {
    startRinging().catch(() => toast(t('settings.ringFail'), 5000));
    toast(t('settings.ringOn'));
  } else {
    stopRinging();
    toast(t('settings.ringOff'));
  }
});

/* ---------- App Lock (PIN, Duress & WebAuthn PRF) + Auto-Lock ---------- */

const VALID_AUTOLOCK = new Set([0, 1, 5, 15, 30]);
let lastActivityAt = Date.now();
let hiddenAt = 0;

function getAutoLockMinutes() {
  try {
    const raw = localStorage.getItem(AUTO_LOCK_KEY);
    if (raw === null) return 5;
    const n = Number(raw);
    return VALID_AUTOLOCK.has(n) ? n : 5;
  } catch { return 5; }
}

function lockAppNow() {
  if (!isLockEnabled() || !isVaultUnlocked()) return;
  if (vcall?.pc) return;
  stopVcallRingtone();
  if (callTransport) { try { callTransport.close(); } catch {} callTransport = null; }
  callKick = null;
  teardownConnection();
  stopRinging();
  hideCallBanner();
  lockVault();
  contactsCache = [];
  chatSearch.close();
  historySearch.close();
  clearLogElements($('chat-log'));
  clearLogElements($('history-log'));
  // i nomi non devono restare nella pagina dietro al blocco
  $('home-chats-list').textContent = '';
  $('contacts-list').textContent = '';
  $('chat-peer-name').textContent = '';
  $('btn-unlock-bio').hidden = !isBiometricEnabled();
  setStatus($('unlock-error'), '');
  showScreen('screen-lock');
}

function checkAutoLock(elapsedMs = Date.now() - lastActivityAt) {
  if (!isLockEnabled() || !isVaultUnlocked()) return false;
  const mins = getAutoLockMinutes();
  if (mins > 0 && elapsedMs >= mins * 60000) {
    lockAppNow();
    return true;
  }
  return false;
}

{
  let lastTouchStamp = 0;
  const markActivity = () => {
    const now = Date.now();
    if (now - lastTouchStamp < 5000) return;
    lastTouchStamp = now;
    lastActivityAt = now;
  };
  for (const ev of ['pointerdown', 'keydown', 'touchstart', 'input']) {
    document.addEventListener(ev, markActivity, { passive: true });
  }
  const autoLockTimer = setInterval(() => { checkAutoLock(); }, 15000);
  if (typeof autoLockTimer.unref === 'function') autoLockTimer.unref();
}

function refreshLockUI() {
  const on = isLockEnabled();
  const bioOn = on && isBiometricEnabled();
  const bioSup = on && isBiometricSupported();
  $('btn-lock-clear').hidden = !on;
  $('btn-lock-bio').hidden = !bioSup && !bioOn;
  $('btn-lock-bio').textContent = bioOn ? t('settings.lockBioDisable') : t('settings.lockBioEnable');
  $('btn-lock-setup').textContent = on ? t('settings.lockChange') : t('settings.lockSet');
  $('lock-state').textContent = on
    ? (bioOn ? t('settings.lockOnBio') : t('settings.lockOn'))
    : t('settings.lockOff');
  if ($('autolock-row')) $('autolock-row').hidden = !on;
  if ($('select-autolock')) $('select-autolock').value = String(getAutoLockMinutes());
}

if ($('select-autolock')) {
  $('select-autolock').addEventListener('change', () => {
    const v = String($('select-autolock').value);
    try { localStorage.setItem(AUTO_LOCK_KEY, v); } catch {}
    lastActivityAt = Date.now();
    toast(t('settings.autoLockSaved'));
  });
}

$('btn-lock-setup').addEventListener('click', async () => {
  const pin = await promptModal(t('lock.pinPrompt'), {
    title: t('lock.pinModalTitle'), placeholder: t('lock.pinPh'), inputType: 'password',
  });
  if (pin === null) return;
  const duressPin = await promptModal(t('lock.duressPrompt'), {
    title: t('lock.duressTitle'), placeholder: t('lock.duressPh'), inputType: 'password',
  });
  try {
    await setupLock({ pin, duressPin: duressPin || '' });
    lastActivityAt = Date.now();
    contactsCache = await loadVaultContacts();
    refreshLockUI();
    toast(t('lock.pinOk'));
  } catch (err) {
    toast(t('lock.pinErr', { err: errMsg(err) }), 5000);
  }
});

$('btn-lock-bio').addEventListener('click', async () => {
  if (isBiometricEnabled()) {
    if (!(await confirmModal(t('lock.bioDisableConfirm')))) return;
    disableBiometricLock();
    refreshLockUI();
    toast(t('lock.bioOffToast'));
    return;
  }
  const pin = await promptModal(t('lock.bioPinPrompt'), {
    title: t('lock.bioTitle'), placeholder: t('lock.bioCurPh'), inputType: 'password',
  });
  if (pin === null) return;
  try {
    await enableBiometricLock({ pin, alias: identity?.alias || 'UrielChat' });
    refreshLockUI();
    toast(t('lock.bioOkToast'));
  } catch (err) {
    toast(t('lock.bioErrToast', { err: errMsg(err) }), 6000);
  }
});

$('btn-lock-clear').addEventListener('click', async () => {
  if (!(await confirmModal(t('lock.clearConfirm')))) return;
  await clearLock();
  refreshLockUI();
  toast(t('lock.clearToast'));
});

$('btn-unlock-bio').addEventListener('click', async () => {
  setStatus($('unlock-error'), t('lock.bioChecking'));
  const res = await unlockWithBiometric();
  if (res === 'ok') {
    setStatus($('unlock-error'), '');
    await enterHome();
  } else {
    setStatus($('unlock-error'), t('lock.bioFail'));
  }
});

$('form-unlock').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pin = $('input-unlock-pin').value;
  $('input-unlock-pin').value = '';
  const res = await verifyPin(pin);
  if (res === 'duress') {
    identity = null;
    contactsCache = [];
    pendingOutbox.clear();
    forgetHistoryKey();
    showScreen('screen-onboarding');
    toast(t('lock.duress'));
    return;
  }
  if (res !== 'ok') {
    setStatus($('unlock-error'), t('lock.badPin'));
    return;
  }
  setStatus($('unlock-error'), '');
  await enterHome();
});

/* ---------- notifiche ad app chiusa (opt-in, richiede un server) ---------- */

async function refreshPushUI() {
  const cfg = loadPushConfig();
  $('input-push-url').value = cfg.url;
  $('input-push-vapid').value = cfg.vapid;
  $('input-push-admin').value = cfg.adminSecret || '';
  $('toggle-push').checked = cfg.on;
  if (!pushSupported()) {
    $('toggle-push').disabled = true;
    $('push-state').textContent = (isIosDevice() && !isStandalone())
      ? t('settings.pushIosInstall')
      : t('settings.pushUnsupported');
    return;
  }
  $('toggle-push').disabled = false;
  if (!cfg.on) {
    $('push-state').textContent = cfg.url ? t('settings.pushOffCfg') : t('settings.pushOffDef');
    return;
  }
  try {
    const info = await probePush(cfg.url);
    $('push-state').textContent = info.persistent ? t('settings.pushOnOk') : t('settings.pushOnVol');
  } catch (err) {
    $('push-state').textContent = t('settings.pushOnErr', { err: errMsg(err) });
  }
}

function clearContactWakeCapabilities(url, adminSecret) {
  const list = loadContacts();
  let changed = false;
  for (const c of list) {
    if (c.wakeCapHash) {
      if (url) revokeCapability({ url, adminSecret, hash: c.wakeCapHash }).catch(() => {});
      delete c.wakeCapHash;
      changed = true;
    }
  }
  if (changed) saveContacts(list);
}

async function onPushEndpointChanged(newUrl, newVapid, newAdmin) {
  const prev = loadPushConfig();
  if (prev.on) {
    try { await disablePush({ url: prev.url, adminSecret: prev.adminSecret, identity, contacts: loadContacts() }); } catch {}
    toast(t('settings.pushEndpointChanged'), 5000);
  }
  clearContactWakeCapabilities(prev.url, prev.adminSecret);
  savePushConfig({ url: newUrl, vapid: newVapid, adminSecret: newAdmin, on: false });
  await refreshPushUI();
}

$('input-push-url').addEventListener('change', () => {
  const cfg = loadPushConfig();
  onPushEndpointChanged($('input-push-url').value.trim(), cfg.vapid, cfg.adminSecret);
});
$('input-push-vapid').addEventListener('change', () => {
  const cfg = loadPushConfig();
  onPushEndpointChanged(cfg.url, $('input-push-vapid').value.trim(), cfg.adminSecret);
});
$('input-push-admin').addEventListener('change', () => {
  const cfg = loadPushConfig();
  savePushConfig({ url: cfg.url, vapid: cfg.vapid, adminSecret: $('input-push-admin').value.trim(), on: cfg.on });
});

$('toggle-push').addEventListener('change', async () => {
  const on = $('toggle-push').checked;
  let url = $('input-push-url').value.trim();
  let vapid = $('input-push-vapid').value.trim();
  const adminSecret = $('input-push-admin').value.trim();
  if (!on) {
    try { await disablePush({ url, adminSecret, identity, contacts: loadContacts() }); toast(t('settings.pushOffToast')); }
    catch (err) { toast(t('settings.pushOffErr', { err: errMsg(err) }), 6000); }
    clearContactWakeCapabilities(url, adminSecret);
    await refreshPushUI();
    return;
  }
  if (!url && !vapid) {
    url = DEFAULT_PUSH_URL;
    vapid = DEFAULT_PUSH_VAPID;
  }
  try {
    const out = await enablePush({ url, vapid, adminSecret, identity, contacts: loadContacts() });
    clearContactWakeCapabilities(url, adminSecret);
    toast(t('settings.pushOnToast', { n: out.contacts }), 5000);
  } catch (err) {
    $('toggle-push').checked = false;
    toast(t('settings.pushOnFail', { err: errMsg(err) }), 8000);
  }
  await refreshPushUI();
});

function syncPush() {
  const cfg = loadPushConfig();
  const contacts = loadContacts();
  if (!cfg.on || !contacts.some((c) => c.ecdhPub)) return;
  enablePush({ url: cfg.url, vapid: cfg.vapid, adminSecret: cfg.adminSecret, identity, contacts })
    .catch(() => { /* server irraggiungibile */ });
}

function wakeContactBestEffort(contact) {
  const cfg = loadPushConfig();
  if ((!cfg.on && !contact?.wake?.url) || !contact) return;
  wakeContact({ identity, contact }).then((esito) => {
    if (esito === 'expired') console.warn('push: sottoscrizione del contatto scaduta');
  }).catch(() => { /* mai bloccante */ });
}

/* ---------- installazione della PWA ---------- */

function isStandalone() {
  return window.matchMedia?.('(display-mode: standalone)').matches === true
    || window.matchMedia?.('(display-mode: window-controls-overlay)').matches === true
    || window.navigator.standalone === true;
}

function refreshInstallButton() {
  const btn = $('btn-install');
  if (!btn) return;
  btn.hidden = isStandalone() || (!installEvent && !isIosDevice());
}

window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  installEvent = e;
  refreshInstallButton();
});
window.addEventListener('appinstalled', () => {
  installEvent = null;
  refreshInstallButton();
  toast(t('pwa.installed'));
});

$('btn-install').addEventListener('click', async () => {
  if (installEvent) {
    installEvent.prompt();
    try { await installEvent.userChoice; } catch { /* annullato */ }
    installEvent = null;
    refreshInstallButton();
    return;
  }
  await infoModal(t('pwa.iosSteps'), { title: t('pwa.iosTitle'), okText: t('pwa.iosOk') });
});
refreshInstallButton();

function teardownConnection() {
  pendingAutoVoiceCallFp = null;
  chatSearch.close();
  closeInviteReturnTransport();
  if (activeConn?.pending?.cancel) try { activeConn.pending.cancel(); } catch {}
  if (activeConn?.session) try { destroySession(activeConn.session); } catch {}
  if (activeConn?.channel) try { activeConn.channel.close(); } catch {}
  if (activeConn?.pc) try { activeConn.pc.close(); } catch {}
  stopWaitCountdown();
  stopAllCameras();
  incomingFiles.clear();
  clearPendingAttachment();
  sessionHistoryBuf = [];
  activeConn = null;
  accepting = false;
}

/* ---------- barra inferiore Home (About / Guide / Support) ---------- */

function refreshModePill() { /* sostituita dalla barra About / Guide / Support */ }

$('btn-home-about').addEventListener('click', () => {
  infoModal(t('about.body'), {
    title: t('about.title'),
    okText: t('pwa.iosOk'),
    link: { label: t('about.siteLink'), url: 'https://chat.urielsec.com' },
  });
});
$('btn-home-guide').addEventListener('click', () => {
  infoModal(t('guide.body'), {
    title: t('guide.title'),
    okText: t('pwa.iosOk'),
  });
});
$('btn-home-support').addEventListener('click', () => {
  window.open('https://chat.urielsec.com/#links', '_blank', 'noopener,noreferrer');
});

/* ---------- backup cifrato (salva / ripristina) ---------- */

async function exportEncryptedBackup() {
  if (!identity) return;
  const pw = await promptModal(t('backup.pwAsk'), {
    title: t('backup.exportTitle'),
    inputType: 'password',
    placeholder: '••••••••••',
  });
  if (pw === null) return;
  if (!validateBackupPassword(pw).ok) {
    toast(t('backup.pwWeak'), 7000);
    return;
  }
  const pw2 = await promptModal(t('backup.pwConfirm'), {
    title: t('backup.exportTitle'),
    inputType: 'password',
    placeholder: '••••••••••',
  });
  if (pw2 === null) return;
  if (pw !== pw2) {
    toast(t('backup.pwMismatch'), 5000);
    return;
  }
  try {
    const contacts = loadContacts().map((c) => {
      const copy = { ...c };
      delete copy.wakeCapHash;
      return copy;
    });
    const history = {};
    let msgCount = 0;
    for (const c of contacts) {
      if (!c.fingerprint) continue;
      const entries = await loadContactHistory(c.fingerprint);
      if (entries.length) {
        history[c.fingerprint] = entries;
        msgCount += entries.length;
      }
    }
    const identityKeys = await exportIdentityKeys(identity);
    const pushCfg = loadPushConfig();
    const payload = {
      v: 1,
      exportedAt: Date.now(),
      alias: identity.alias,
      identityKeys,
      contacts,
      history,
      settings: {
        stun: useStun(),
        relayOnly: useRelayOnly(),
        torMode: $('toggle-tor-mode') ? Boolean($('toggle-tor-mode').checked && isWebRtcAvailable()) : false,
        autoLockMin: getAutoLockMinutes(),
        ringtone: ringtoneEnabled(),
        contactsSort: getContactsSort(),
        homeView: homeView(),
        relay: getRelayUrl(),
        transport: getTransportMode(),
        historyEnabled: isHistoryEnabled(),
        pushUrl: pushCfg.url || '',
        pushVapid: pushCfg.vapid || '',
        pushAdmin: pushCfg.adminSecret || '',
      },
    };
    const encrypted = await encryptBackupPayload(payload, pw);
    const blob = new Blob([encrypted], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const now = new Date();
    const stamp = now.getFullYear()
      + String(now.getMonth() + 1).padStart(2, '0')
      + String(now.getDate()).padStart(2, '0') + '-'
      + String(now.getHours()).padStart(2, '0')
      + String(now.getMinutes()).padStart(2, '0');
    const a = document.createElement('a');
    a.href = url;
    a.download = 'urielchat-backup-' + stamp + '.urielbackup';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    toast(t(identityKeys ? 'backup.exportOk' : 'backup.exportOkLegacy', { n: contacts.length, m: msgCount }), 7000);
  } catch (err) {
    toast(t('backup.exportErr', { err: errMsg(err) }), 6000);
  }
}

async function handleBackupImportFile(file) {
  if (!file) return;
  let rawText;
  try { rawText = await file.text(); } catch (err) {
    toast(t('backup.importErr', { err: errMsg(err) }), 6000);
    return;
  }
  const pw = await promptModal(t('backup.importPwAsk'), {
    title: t('backup.importTitle'),
    inputType: 'password',
    placeholder: '••••••••••',
  });
  if (pw === null) return;
  let data;
  try {
    data = await decryptBackupPayload(rawText, pw);
  } catch (err) {
    toast(t('backup.importErr', { err: errMsg(err) }), 6000);
    return;
  }
  const contacts = Array.isArray(data.contacts) ? normalizeContactsList(data.contacts) : [];
  const historyMap = (data.history && typeof data.history === 'object') ? data.history : {};
  let msgCount = 0;
  for (const fp of Object.keys(historyMap)) {
    if (Array.isArray(historyMap[fp])) msgCount += historyMap[fp].length;
  }
  const alias = String(data.alias || 'UrielChat');
  if (identity) {
    const ok = await confirmModal(t('backup.importConfirm', { alias, n: contacts.length, m: msgCount }), {
      title: t('backup.importTitle'),
      danger: true,
    });
    if (!ok) return;
  }
  try {
    teardownConnection();
    stopRinging();
    if (data.identityKeys?.ecdsaJwk && data.identityKeys?.ecdhJwk) {
      identity = await importIdentityKeys({ alias, ...data.identityKeys });
    } else if (!identity) {
      identity = await createIdentity(alias);
    }
    const cleanContacts = contacts.map((c) => {
      const copy = { ...c };
      delete copy.wakeCapHash;
      return copy;
    });
    saveContacts(cleanContacts);
    for (const [fp, entries] of Object.entries(historyMap)) {
      if (Array.isArray(entries) && entries.length) {
        await replaceContactHistory(fp, entries);
      }
    }
    if (data.settings && typeof data.settings === 'object') {
      if (typeof data.settings.historyEnabled === 'boolean') setHistoryEnabled(data.settings.historyEnabled);
      if (typeof data.settings.stun === 'boolean') localStorage.setItem(STUN_KEY, data.settings.stun ? '1' : '0');
      if (typeof data.settings.relayOnly === 'boolean') localStorage.setItem(RELAY_ONLY_KEY, data.settings.relayOnly ? '1' : '0');
      if (typeof data.settings.torMode === 'boolean') localStorage.setItem(TOR_MODE_KEY, data.settings.torMode ? '1' : '0');
      if (Number.isInteger(data.settings.autoLockMin) && VALID_AUTOLOCK.has(data.settings.autoLockMin)) {
        localStorage.setItem(AUTO_LOCK_KEY, String(data.settings.autoLockMin));
      }
      if (typeof data.settings.ringtone === 'boolean') {
        localStorage.setItem(RINGTONE_KEY, data.settings.ringtone ? '1' : '0');
        if ($('toggle-ringtone')) $('toggle-ringtone').checked = data.settings.ringtone;
      }
      if (CONTACT_SORTS.has(data.settings.contactsSort)) {
        localStorage.setItem(CONTACTS_SORT_KEY, data.settings.contactsSort);
      }
      if (data.settings.homeView === 'chat' || data.settings.homeView === 'classic') setHomeView(data.settings.homeView);
      if ($('toggle-stun')) $('toggle-stun').checked = localStorage.getItem(STUN_KEY) !== '0';
      if ($('toggle-relay-only')) $('toggle-relay-only').checked = localStorage.getItem(RELAY_ONLY_KEY) === '1';
      if ($('toggle-tor-mode') && isWebRtcAvailable()) $('toggle-tor-mode').checked = localStorage.getItem(TOR_MODE_KEY) === '1';
      if (typeof data.settings.relay === 'string') localStorage.setItem(RELAY_KEY, data.settings.relay);
      if (typeof data.settings.transport === 'string') localStorage.setItem(TRANSPORT_KEY, data.settings.transport);
      if (data.settings.pushUrl || data.settings.pushVapid) {
        savePushConfig({
          url: data.settings.pushUrl || '',
          vapid: data.settings.pushVapid || '',
          adminSecret: data.settings.pushAdmin || '',
          on: false,
        });
      }
    }
    await enterHome();
    toast(t('backup.importOk', { n: cleanContacts.length, m: msgCount }), 6000);
  } catch (err) {
    toast(t('backup.importErr', { err: errMsg(err) }), 6000);
  }
}

function triggerBackupImportPicker() {
  const input = $('input-backup-file');
  if (!input) return;
  input.value = '';
  input.click();
}

$('btn-backup-export').addEventListener('click', exportEncryptedBackup);
$('btn-backup-import').addEventListener('click', triggerBackupImportPicker);
$('btn-home-import').addEventListener('click', triggerBackupImportPicker);
$('btn-onb-import').addEventListener('click', triggerBackupImportPicker);
$('input-backup-file').addEventListener('change', () => {
  const f = $('input-backup-file').files?.[0];
  $('input-backup-file').value = '';
  if (f) handleBackupImportFile(f);
});

/* ---------- impostazioni & wipe ---------- */

$('btn-wipe').addEventListener('click', async () => {
  if (!(await confirmModal(t('settings.wipeConfirm'), { danger: true }))) return;
  teardownConnection();
  stopRinging();
  hideCallBanner();
  const cfg = loadPushConfig();
  const contacts = loadContacts();
  try { await disablePush({ url: cfg.url, adminSecret: cfg.adminSecret, identity, contacts }); } catch { /* best effort */ }
  if (cfg.url) {
    for (const c of contacts) {
      if (c.wakeCapHash) {
        try { await revokeCapability({ url: cfg.url, adminSecret: cfg.adminSecret, hash: c.wakeCapHash }); } catch {}
      }
    }
  }
  await dbWipeAll();
  contactsCache = [];
  try {
    localStorage.removeItem(HISTORY_KEY);
    for (const k of Object.keys(localStorage)) if (k.startsWith('urielchat-')) localStorage.removeItem(k);
  } catch { /* storage bloccato */ }
  try {
    const regs = await navigator.serviceWorker?.getRegistrations?.() || [];
    for (const r of regs) await r.unregister();
    for (const k of await caches.keys()) if (k.startsWith('urielchat-')) await caches.delete(k);
  } catch { /* best effort */ }
  toast(t('settings.wipeDone'));
  setTimeout(() => location.reload(), 800);
});

/* ---------- lingua EN / IT ---------- */

document.querySelectorAll('[data-lang-btn]').forEach((btn) => {
  btn.addEventListener('click', () => setLang(btn.dataset.langBtn));
});

onLangChange(() => {
  refreshModePill();
  if (identity) {
    $('home-identity').textContent = t('home.fpLabel', { fp: formatFingerprint(identity.fingerprint) });
  }
  refreshLockUI();
  refreshNotifyState();
  refreshPushUI();
  probeRelay($('input-relay-url').value.trim());
  if ($('toggle-history')) $('toggle-history').checked = isHistoryEnabled();
  renderContacts();
  if (activeHistoryContact) $('history-peer-sub').textContent = t('history.sub');
  refreshVerifyState();
  if ($('menu-ttl')) $('menu-ttl').textContent = t('chat.ttlMenu', { val: chatTtlSec ? chatTtlSec + 's' : 'Off' });
  refreshChatHeaderStatus();
  refreshChatOffer();
});

/**
 * Il service worker chiede: questo push è di chi sta rispondendo a me?
 * Se sto chiamando si chiede tempo ("wait"), altrimenti si risponde subito no.
 */
navigator.serviceWorker?.addEventListener?.('message', async (e) => {
  const port = e.ports?.[0];
  if (e.data?.k !== 'push-query' || !port) return;
  // chiamata annullata nel frattempo: il collegamento non è più atteso
  if (!answerWatch.active || (answerWatch.calling && !callTransport)) { port.postMessage({ answer: false }); return; }
  port.postMessage({ wait: true });
  port.postMessage({ answer: await answerWatch.isAnswer(), body: t('ring.answeringBody') });
});

/* ---------- avvio ---------- */

async function registerServiceWorker() {
  if (!('serviceWorker' in navigator)) return;
  const hadController = Boolean(navigator.serviceWorker.controller);
  let swReloaded = false;
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (!hadController || swReloaded) return;
    if (activeConn) return;   // chat aperta, anche solo in lettura: niente ricaricamenti a sorpresa
    swReloaded = true;
    location.reload();
  });
  try {
    swReg = await navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' });
    swReg.update().catch(() => {});
  } catch (err) {
    console.warn('SW non registrato:', err?.message || String(err));
  }
}

(async () => {
  applyI18n();
  // in parallelo: dipende dalla rete e non deve ritardare la lettura del profilo
  registerServiceWorker();
  refreshModePill();
  try { identity = await loadIdentity(); } finally { markIdentityChecked(); }
  if (identity) {
    if (isLockEnabled()) {
      $('btn-unlock-bio').hidden = !isBiometricEnabled();
      showScreen('screen-lock');
    } else await enterHome();
  }
})();
