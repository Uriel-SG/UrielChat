import { test, expect } from './fixtures.mjs';

/**
 * E2E: chat con i contatti salvati.
 *  - aprire una chat è silenzioso: l'avviso parte solo scrivendo o collegandosi;
 *  - i messaggi in attesa sopravvivono alla chiusura dell'app, cifrati;
 *  - pagina principale "Classica" / "Chat", con la domanda dopo il primo contatto;
 *  - proposta di salvataggio e schermata d'invito.
 */

const RELAY_URL = 'https://localhost:8443/relay';
const CONTACTS = 'urielchat-contacts-v1';
const VIEW = 'urielchat-home-view-v1';

async function device(browser, alias, { human = false, share = false } = {}) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  await context.route((u) => u.hostname !== 'localhost', (r) => r.abort());
  await context.addInitScript(([relay, asHuman, canShare]) => {
    localStorage.setItem('urielchat-relay-v1', relay);
    // con webdriver l'app salta le domande automatiche: qui a volte servono
    if (asHuman) {
      Object.defineProperty(Navigator.prototype, 'webdriver', { get: () => false });
      localStorage.setItem('urielchat_notif_asked_v1', '1');
    }
    if (canShare) navigator.share = async (d) => { window.__shared = d; };
  }, [RELAY_URL, human, share]);
  const page = await context.newPage();
  const relayPosts = [];
  page.on('request', (r) => { if (r.method() === 'POST' && r.url().includes('/relay')) relayPosts.push(r.url()); });
  await page.goto('/');
  await page.fill('#input-alias', alias);
  await page.click('#form-onboarding button[type="submit"]');
  if (human) await page.click('#btn-wiz-skip-all');
  await expect(page.locator('#screen-home')).toHaveClass(/active/);
  const id = await page.evaluate(async () => {
    const { loadIdentity } = await import('/js/crypto/identity.js');
    const { toHex } = await import('/js/crypto/util.js');
    const me = await loadIdentity();
    return { alias: me.alias, fingerprint: me.fingerprint, ecdhPub: toHex(me.ecdhPubRaw) };
  });
  return { context, page, id, relayPosts };
}

const setContacts = async (d, list, view = null) => {
  await d.page.evaluate(([k, l, vk, v]) => {
    localStorage.setItem(k, JSON.stringify(l));
    if (v) localStorage.setItem(vk, v);
  }, [CONTACTS, list, VIEW, view]);
  await d.page.reload();
  await expect(d.page.locator('#screen-home')).toHaveClass(/active/);
};
const card = (o, extra = {}) => ({ ...o.id, pk: null, savedAt: Date.now(), ...extra });
const fake = (alias, n, extra = {}) => ({ alias, fingerprint: n.toString(16).padStart(2, '0').repeat(32), pk: null, ecdhPub: null, savedAt: Date.now() - n * 1000, ...extra });
const send = async (d, text) => { await d.page.fill('#input-message', text); await d.page.press('#input-message', 'Enter'); };

test('aprire una chat è silenzioso; scrivere avvisa il contatto e il messaggio arriva', async ({ browser }) => {
  const [a, b] = await Promise.all([device(browser, 'Alice'), device(browser, 'Bob')]);
  await setContacts(a, [card(b)], 'chat');
  await setContacts(b, [card(a)], 'chat');
  await a.page.waitForTimeout(1500);
  a.relayPosts.length = 0;

  await a.page.click('.chat-row-open');
  await expect(a.page.locator('#screen-chat')).toHaveClass(/active/);
  await expect(a.page.locator('#chat-peer-status')).toContainText('non collegato');
  await expect(a.page.locator('#chat-offer-text')).toContainText('Bob riceverà un avviso');
  expect((await a.page.locator('#input-message').boundingBox()).height).toBeGreaterThan(32);
  await b.page.waitForTimeout(4000);
  await expect(b.page.locator('#call-banner')).toBeHidden();
  expect(a.relayPosts).toEqual([]);           // nulla è partito verso l'esterno

  await send(a, 'ci sei?');
  await expect(a.page.locator('.msg.out .msg-status')).toHaveAttribute('data-status', 'queued');
  await expect(b.page.locator('#call-banner')).toBeVisible({ timeout: 30000 });
  await b.page.click('#btn-ring-answer');
  await expect(b.page.locator('#chat-log')).toContainText('ci sei?', { timeout: 40000 });
  await expect(a.page.locator('.msg.out .msg-status')).toHaveAttribute('data-status', 'delivered', { timeout: 15000 });

  // Bob esce: Alice può continuare a scrivere e Bob viene avvisato di nuovo
  await b.page.click('#btn-chat-back');
  await expect(a.page.locator('#chat-peer-status')).toContainText('non collegato', { timeout: 20000 });
  await send(a, 'secondo giro');
  await expect(b.page.locator('#call-banner')).toBeVisible({ timeout: 40000 });
  await b.page.click('#btn-ring-answer');
  await expect(b.page.locator('#chat-log')).toContainText('secondo giro', { timeout: 40000 });
  // la cronologia è lì, una volta sola
  await expect(b.page.locator('#chat-log .msg.in', { hasText: 'ci sei?' })).toHaveCount(1);
  await a.context.close();
  await b.context.close();
});

test('messaggi in attesa: restano dopo la chiusura dell\'app, cifrati, e vengono consegnati', async ({ browser }) => {
  const [a, b] = await Promise.all([device(browser, 'Alice'), device(browser, 'Bob')]);
  await setContacts(a, [card(b)], 'chat');
  await setContacts(b, [card(a)], 'chat');
  await b.page.evaluate(() => localStorage.setItem('urielchat-ring-v1', '0'));
  await b.page.goto('about:blank');           // Bob ha l'app chiusa

  await a.page.click('.chat-row-open');
  await send(a, 'primo-in-attesa');
  await send(a, 'secondo-in-attesa');
  await expect(a.page.locator('.msg.out')).toHaveCount(2);
  await a.page.waitForTimeout(500);

  await a.page.reload();                      // app chiusa e riaperta
  await expect(a.page.locator('.chat-row-sub')).toContainText('⏳ 2');
  const raw = await a.page.evaluate(() => new Promise((res, rej) => {
    const r = indexedDB.open('urielchat');
    r.onerror = () => rej(r.error);
    r.onsuccess = () => {
      const s = r.result.transaction('kv').objectStore('kv');
      const keys = s.getAllKeys(); const vals = s.getAll();
      vals.onsuccess = () => res({ keys: keys.result, dump: JSON.stringify(vals.result) + JSON.stringify(localStorage) });
    };
  }));
  expect(raw.keys.some((k) => k.startsWith('outbox:'))).toBe(true);
  expect(raw.dump).not.toContain('in-attesa');

  await a.page.click('.chat-row-open');
  await expect(a.page.locator('.msg.out')).toHaveText([/primo-in-attesa/, /secondo-in-attesa/]);
  await expect(a.page.locator('#chat-offer-text')).toContainText('2 messaggi in attesa');
  await a.page.click('#btn-chat-connect');
  await b.page.goto('/');
  await b.page.click('.chat-row-open');
  await b.page.click('#btn-chat-connect');
  await expect(b.page.locator('.msg.in')).toHaveText([/primo-in-attesa/, /secondo-in-attesa/], { timeout: 60000 });

  // consegnati: non sono più in attesa, ma restano nella conversazione
  await a.page.click('#btn-chat-back');
  await expect(a.page.locator('#screen-home')).toHaveClass(/active/);
  await a.page.waitForTimeout(300);           // la voce di cronologia del browser rientra
  await a.page.reload();
  await expect(a.page.locator('.chat-row-sub')).not.toContainText('⏳');
  await a.page.click('.chat-row-open');
  await expect(a.page.locator('#chat-log')).toContainText('secondo-in-attesa');
  await expect(a.page.locator('.msg-status[data-status="queued"]')).toHaveCount(0);
  await a.context.close();
  await b.context.close();
});

test('messaggi in attesa effimeri o con cronologia spenta: mai scritti su disco; eliminati = non inviati', async ({ browser }) => {
  const a = await device(browser, 'Alice');
  const b = await device(browser, 'Bob');
  await setContacts(a, [card(b)], 'chat');
  const stored = () => a.page.evaluate(async (fp) => (await (await import('/js/store/history.js')).loadOutbox(fp)).map((m) => m.text), b.id.fingerprint);

  await a.page.click('.chat-row-open');
  await send(a, 'normale');
  await expect.poll(stored).toEqual(['normale']);
  await a.page.click('#btn-chat-menu');
  await a.page.click('#menu-ttl');
  await send(a, 'effimero');
  await a.page.waitForTimeout(400);
  expect(await stored()).toEqual(['normale']);

  await a.page.locator('.msg.out', { hasText: 'normale' }).click({ button: 'right' });
  await a.page.click('#msg-sheet-delete');
  await a.page.click('#uc-modal-ok');
  await expect.poll(stored).toEqual([]);

  await a.page.evaluate(() => localStorage.setItem('uriel.history', '0'));
  await a.page.click('#btn-chat-back');
  await a.page.click('.chat-row-open');
  await send(a, 'senza-cronologia');
  await a.page.waitForTimeout(400);
  expect(await stored()).toEqual([]);
  await a.context.close();
  await b.context.close();
});

test('visualizzazione Chat: elenco, orari, ricerca, menu ed eliminazione', async ({ browser }) => {
  const a = await device(browser, 'Alice');
  const at = (days, h, m) => { const d = new Date(); d.setDate(d.getDate() - days); d.setHours(h, m, 0, 0); return d.getTime(); };
  const midnight = at(0, 0, 0);
  await setContacts(a, [
    fake('Zoe', 1, { lastUsedAt: at(1, 18, 45) }),
    fake('Anna', 2, { lastUsedAt: midnight, verified: true }),
    fake('Luca', 3, { lastUsedAt: at(3, 9, 5) }),
  ]);
  // di partenza è tutto come prima
  await expect(a.page.locator('#home-chats')).toBeHidden();
  await expect(a.page.locator('#btn-contacts')).toBeVisible();
  await expect(a.page.locator('#btn-home-import')).toBeVisible();
  await expect(a.page.locator('#btn-host')).toContainText('Ospita una chat');

  await a.page.click('#btn-settings');
  await a.page.selectOption('#select-home-view', 'chat');
  await a.page.click('#screen-settings .btn-back');
  await expect(a.page.locator('#btn-contacts')).toBeHidden();
  await expect(a.page.locator('#btn-home-import')).toBeHidden();
  await expect(a.page.locator('#btn-host .action-title:visible')).toHaveText('Invita qualcuno');
  await expect(a.page.locator('#btn-join .action-title:visible')).toHaveText('Ho ricevuto un invito');
  await expect(a.page.locator('#home-chats-title')).toHaveText('Contatti (3)');
  await expect(a.page.locator('.chat-row-name')).toHaveText(['Anna ✓', 'Zoe', 'Luca']);
  await expect(a.page.locator('.chat-row-sub').nth(0)).toHaveText('Oggi, 00:00');
  await expect(a.page.locator('.chat-row-sub').nth(1)).toHaveText('Ieri, 18:45');
  await expect(a.page.locator('.chat-row-sub').nth(2)).toHaveText(/^[A-Z][a-zì]+, 09:05$/);
  await expect(a.page.locator('#home-chats-toolbar')).toBeHidden();

  // contatto senza chiave di scambio: si rilegge, ma non si può chiamare
  await a.page.click('.chat-row-open >> nth=0');
  await expect(a.page.locator('#input-message')).toBeDisabled();
  await a.page.click('#btn-chat-back');
  await expect(a.page.locator('#screen-home')).toHaveClass(/active/);

  // elimina dal menu: annullare non fa nulla
  await a.page.click('.chat-row-more >> nth=2');
  await expect(a.page.locator('#contact-sheet-name')).toHaveText('Luca');
  await a.page.click('#contact-sheet-remove');
  await a.page.click('#uc-modal-cancel');
  await expect(a.page.locator('.chat-row')).toHaveCount(3);
  await a.page.click('.chat-row-more >> nth=2');
  await a.page.click('#contact-sheet-remove');
  await a.page.click('#uc-modal-ok');
  await expect(a.page.locator('.chat-row-name')).toHaveText(['Anna ✓', 'Zoe']);

  // da 6 contatti compaiono ricerca e ordinamento
  await setContacts(a, ['Zoe', 'Anna', 'Luca', 'Ugo', 'Pia', 'Leo'].map((n, i) => fake(n, i + 1)));
  await expect(a.page.locator('#home-chats-toolbar')).toBeVisible();
  await a.page.selectOption('#select-home-sort', 'alpha');
  await expect(a.page.locator('.chat-row-name')).toHaveText(['Anna', 'Leo', 'Luca', 'Pia', 'Ugo', 'Zoe']);
  await a.page.fill('#input-home-search', 'l');
  await expect(a.page.locator('.chat-row-name')).toHaveText(['Leo', 'Luca']);
  await a.page.fill('#input-home-search', 'nessuno');
  await expect(a.page.locator('#home-chats-no-match')).toBeVisible();

  // la scelta resta e si può tornare indietro
  await a.page.reload();
  await expect(a.page.locator('.chat-row')).toHaveCount(6);
  await a.page.click('#btn-settings');
  await a.page.selectOption('#select-home-view', 'classic');
  await a.page.click('#screen-settings .btn-back');
  await expect(a.page.locator('#home-chats')).toBeHidden();
  await expect(a.page.locator('.chat-row')).toHaveCount(0);
  await expect(a.page.locator('#btn-contacts')).toBeVisible();
  await a.context.close();
});

test('visualizzazione Chat: scorrono solo le chat, il resto della pagina resta fermo', async ({ browser }) => {
  const a = await device(browser, 'Alice');
  const p = a.page;
  const many = Array.from({ length: 30 }, (_, i) => fake('Contatto ' + (i + 1), i + 1));
  const y = async (sel) => (await p.locator(sel).boundingBox()).y;
  const body = () => p.evaluate(() => { const b = document.querySelector('.home-body'); return b.scrollHeight - b.clientHeight; });
  const install = (on) => p.evaluate((v) => { document.getElementById('btn-install').hidden = !v; }, on);

  await p.setViewportSize({ width: 390, height: 844 });
  await setContacts(a, many, 'chat');
  for (const [width, height, card] of [[390, 844, false], [390, 844, true], [360, 640, false], [360, 640, true], [320, 568, false], [1280, 800, false]]) {
    await p.setViewportSize({ width, height });
    await install(card);
    const list = await p.locator('#home-chats-list').boundingBox();
    const nav = await y('.home-nav-bar');
    expect(await body(), width + 'x' + height).toBeLessThanOrEqual(0);
    expect(list.height).toBeGreaterThan(110);
    expect(list.y + list.height).toBeLessThanOrEqual(nav);
    const before = [await y('#btn-host'), await y('#btn-join'), await y('#input-home-search')];
    await p.mouse.move(list.x + list.width / 2, list.y + list.height / 2);
    await p.mouse.wheel(0, 6000);
    await expect(p.locator('.chat-row-name').last()).toBeInViewport({ ratio: 1 });
    expect([await y('#btn-host'), await y('#btn-join'), await y('#input-home-search')]).toEqual(before);
    await p.locator('#home-chats-list').evaluate((el) => { el.scrollTop = 0; });
  }

  // aprendo una chat e tornando indietro si ritrova lo stesso punto dell'elenco
  await install(false);
  await p.setViewportSize({ width: 390, height: 844 });
  await p.locator('#home-chats-list').evaluate((el) => { el.scrollTop = 700; });
  await p.locator('.chat-row-more >> nth=14').click();
  await expect(p.locator('#contact-sheet-name')).toHaveText('Contatto 15');
  await p.keyboard.press('Escape');
  await p.reload();
  await p.locator('#home-chats-list').evaluate((el) => { el.scrollTop = 700; });
  await p.locator('.chat-row-open >> nth=14').click();
  await expect(p.locator('#screen-chat')).toHaveClass(/active/);
  await p.click('#btn-chat-back');
  await expect(p.locator('#screen-home')).toHaveClass(/active/);
  expect(await p.locator('#home-chats-list').evaluate((el) => el.scrollTop)).toBeGreaterThan(600);

  // telefono in orizzontale: scorre la pagina e si arriva comunque in fondo
  await p.setViewportSize({ width: 740, height: 360 });
  expect(await body()).toBeGreaterThan(0);
  await p.locator('.chat-row-name').last().scrollIntoViewIfNeeded();
  await expect(p.locator('.chat-row-name').last()).toBeInViewport({ ratio: 1 });

  // pochi contatti: il riquadro è alto quanto le chat, senza scorrimento
  await p.setViewportSize({ width: 390, height: 844 });
  await setContacts(a, many.slice(0, 3), 'chat');
  const few = await p.locator('#home-chats-list').evaluate((el) => [el.scrollHeight - el.clientHeight, el.clientHeight, el.children[0].offsetHeight]);
  expect(few[0]).toBe(0);
  expect(few[1]).toBeLessThan(few[2] * 3 + 6);
  await a.context.close();
});

for (const answer of ['sì', 'no']) {
  test('primo contatto: proposta di salvarlo, poi la domanda sulla pagina principale (' + answer + ')', async ({ browser }) => {
    const [a, b] = await Promise.all([device(browser, 'Alice', { human: true }), device(browser, 'Bob', { human: true })]);
    await a.page.waitForTimeout(800);
    await expect(a.page.locator('#uc-modal')).toBeHidden();      // nessun contatto: nessuna domanda
    await a.page.click('#btn-host');
    await expect(a.page.locator('#host-code-text')).toHaveValue(/^UC3I\./, { timeout: 15000 });
    const invite = await a.page.inputValue('#host-code-text');
    await b.page.click('#btn-join');
    await b.page.click('#tab-paste');
    await b.page.fill('#input-invite', invite);
    await b.page.click('#btn-accept-invite');
    for (const d of [a, b]) await expect(d.page.locator('#screen-chat')).toHaveClass(/active/, { timeout: 40000 });

    await expect(a.page.locator('#chat-offer-text')).toHaveText('Vuoi salvare Bob tra i contatti?');
    await b.page.click('#btn-chat-save-no');
    await expect(b.page.locator('#chat-offer')).toBeHidden();
    await a.page.click('#btn-chat-save');
    await expect(a.page.locator('#chat-offer')).toBeHidden();
    expect(await a.page.evaluate((k) => JSON.parse(localStorage.getItem(k)).map((c) => c.alias), CONTACTS)).toEqual(['Bob']);

    await a.page.click('#btn-chat-back');
    await expect(a.page.locator('#uc-modal-title')).toHaveText('Le chat nella pagina principale?');
    await a.page.click(answer === 'sì' ? '#uc-modal-ok' : '#uc-modal-cancel');
    if (answer === 'sì') await expect(a.page.locator('.chat-row-name')).toHaveText(['Bob']);
    else await expect(a.page.locator('#btn-contacts')).toBeVisible();

    // chiesto una volta sola; chi non ha salvato nessuno non vede la domanda
    await a.page.reload();
    await expect(a.page.locator('#screen-home')).toHaveClass(/active/);
    await b.page.click('#btn-chat-back');
    await a.page.waitForTimeout(1200);
    await expect(a.page.locator('#uc-modal')).toBeHidden();
    await expect(b.page.locator('#uc-modal')).toBeHidden();
    await a.context.close();
    await b.context.close();
  });
}

test('invito: condivisione in primo piano sul telefono, codice chiuso, QR ingrandibile', async ({ browser }) => {
  const a = await device(browser, 'Alice', { share: true });
  await a.page.click('#btn-host');
  await expect(a.page.locator('#host-code-text')).toHaveValue(/^UC3I\./, { timeout: 15000 });
  await expect(a.page.locator('#btn-share-invite')).toHaveClass(/btn-primary/);
  await expect(a.page.locator('#btn-copy-link')).toHaveClass(/btn-ghost/);
  await expect(a.page.locator('#host-code-text')).toBeHidden();
  await a.page.click('#btn-share-invite');
  expect(await a.page.evaluate(() => window.__shared.url)).toContain('/invite#join=UC3I.');
  await a.page.click('#host-text-details summary');
  await expect(a.page.locator('#btn-copy-invite')).toBeVisible();

  await a.page.click('#btn-qr-zoom');
  await expect(a.page.locator('#qr-zoom')).toBeVisible();
  const big = await a.page.locator('#qr-zoom-canvas').boundingBox();
  const small = await a.page.locator('#qr-host').boundingBox();
  expect(big.width).toBeGreaterThan(small.width * 1.5);
  const same = await a.page.evaluate(() => {
    const [x, y] = ['qr-host', 'qr-zoom-canvas'].map((i) => document.getElementById(i).toDataURL());
    return x === y;
  });
  expect(same).toBe(true);
  await a.page.click('#qr-zoom');
  await expect(a.page.locator('#qr-zoom')).toBeHidden();
  await expect(a.page.locator('#screen-host')).toHaveClass(/active/);
  await a.context.close();
});

test('blocco con PIN: dopo il blocco i nomi dei contatti non restano nella pagina', async ({ browser }) => {
  const a = await device(browser, 'Alice');
  await setContacts(a, [fake('Segretissima', 1)], 'chat');
  await a.page.evaluate(async () => {
    const { setupLock } = await import('/js/store/vault.js');
    await setupLock({ pin: '4821' });
  });
  await a.page.reload();
  await a.page.fill('#input-unlock-pin', '4821');
  await a.page.click('#form-unlock button[type="submit"]');
  await expect(a.page.locator('.chat-row-name')).toHaveText(['Segretissima']);
  await a.page.evaluate(() => {
    localStorage.setItem('urielchat-autolock-v1', '1');
    const real = Date.now;
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
    document.dispatchEvent(new Event('visibilitychange'));
    Date.now = () => real() + 120000;
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await expect(a.page.locator('#screen-lock')).toHaveClass(/active/);
  expect(await a.page.content()).not.toContain('Segretissima');
  await a.context.close();
});
