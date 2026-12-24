/**
 * UrielChat — modali custom accessibili (sostituiscono window.confirm/prompt).
 */
import { t } from './i18n.js';

const el = (id) => document.getElementById(id);

function renderModalMessage(elNode, text) {
  elNode.textContent = '';
  const parts = String(text || '').split(/(\*\*[^*]+\*\*)/g);
  for (const part of parts) {
    if (!part) continue;
    if (part.startsWith('**') && part.endsWith('**') && part.length > 4) {
      const strong = document.createElement('strong');
      strong.textContent = part.slice(2, -2);
      elNode.appendChild(strong);
    } else {
      elNode.appendChild(document.createTextNode(part));
    }
  }
}

let dismissCurrent = null;   // chiude (come "Annulla") il dialogo eventualmente aperto

function showDialog({ title, message, link = null, inputPlaceholder = null, inputType = 'text', okText = t('menu.confirm'), cancelText = t('menu.cancel'), danger = false, hideCancel = false }) {
  const wrap = el('uc-modal');
  const titleEl = el('uc-modal-title');
  const msgEl = el('uc-modal-msg');
  const linkEl = el('uc-modal-link');
  const inputEl = el('uc-modal-input');
  const okBtn = el('uc-modal-ok');
  const cancelBtn = el('uc-modal-cancel');

  if (!wrap) return Promise.resolve(inputPlaceholder !== null ? null : false);

  // Un solo dialogo alla volta: con due in ascolto sugli stessi pulsanti, un
  // "Conferma" dato al secondo varrebbe anche per il primo.
  dismissCurrent?.();

  titleEl.textContent = title || 'UrielChat';
  renderModalMessage(msgEl, message || '');
  if (linkEl) {
    if (link?.url) {
      linkEl.href = link.url;
      linkEl.textContent = link.label || link.url;
      linkEl.hidden = false;
    } else {
      linkEl.hidden = true;
      linkEl.removeAttribute('href');
      linkEl.textContent = '';
    }
  }
  if (inputPlaceholder !== null) {
    inputEl.hidden = false;
    inputEl.type = inputType;
    inputEl.value = '';
    inputEl.placeholder = inputPlaceholder;
  } else {
    inputEl.hidden = true;
    inputEl.value = '';
  }
  okBtn.textContent = okText;
  cancelBtn.textContent = cancelText;
  cancelBtn.hidden = Boolean(hideCancel);
  okBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
  wrap.hidden = false;
  setTimeout(() => (inputPlaceholder !== null ? inputEl : okBtn).focus(), 10);

  return new Promise((resolve) => {
    const finish = (accepted) => {
      dismissCurrent = null;
      wrap.hidden = true;
      okBtn.removeEventListener('click', onOk);
      cancelBtn.removeEventListener('click', onCancel);
      document.removeEventListener('keydown', onKey);
      if (inputPlaceholder !== null) resolve(accepted ? inputEl.value : null);
      else resolve(Boolean(accepted));
    };
    const onOk = () => finish(true);
    const onCancel = () => finish(false);
    dismissCurrent = onCancel;
    const onKey = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); finish(false); }
      else if (e.key === 'Enter' && inputPlaceholder !== null) { e.preventDefault(); finish(true); }
    };
    okBtn.addEventListener('click', onOk);
    cancelBtn.addEventListener('click', onCancel);
    document.addEventListener('keydown', onKey);
  });
}

export function confirmModal(message, opts = {}) {
  return showDialog({ message, ...opts, inputPlaceholder: null });
}

export function promptModal(message, opts = {}) {
  return showDialog({ message, inputPlaceholder: opts.placeholder ?? '', ...opts });
}

export function infoModal(message, opts = {}) {
  return showDialog({ message, ...opts, inputPlaceholder: null, hideCancel: true });
}
