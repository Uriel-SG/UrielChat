/**
 * UrielChat — riconosce la "sveglia" di chi sta RISPONDENDO alla mia chiamata.
 *
 * Chi risponde esegue la stessa procedura di chi chiama, quindi manda anche lui
 * il push. È voluto: se intanto ho messo via il telefono mi serve. Ma il push è
 * vuoto (privacy) e il service worker non può sapere chi lo manda: senza questo
 * controllo annuncia "Qualcuno ti sta chiamando" a chi è già nella chat.
 *
 * Si risponde "è lui" solo con una prova: lo squillo FIRMATO del contatto che sto
 * chiamando, oppure la chat con lui appena aperta. In ogni altro caso (un altro
 * contatto, nessuna prova entro il tempo) la notifica normale resta.
 */

const PROOF_VALID_MS = 30000;   // quanto vale una prova per un push che arriva dopo
const OTHER_VALID_MS = 10000;   // un altro contatto ha appena squillato: il push è suo
export const ANSWER_WAIT_MS = 12000;   // il push può arrivare qualche secondo prima dello squillo

export class AnswerWatch {
  constructor({ now = () => Date.now() } = {}) {
    this.now = now;
    this.waiters = new Set();
    this._reset(null);
  }

  _reset(fingerprint) {
    this.target = fingerprint;
    this.calling = Boolean(fingerprint);
    this.proofAt = 0;      // prova non ancora abbinata a un push
    this.matched = false;  // il push di questa risposta è già stato riconosciuto
    this.otherAt = 0;
  }

  _settle(verdict) {
    for (const done of [...this.waiters]) done(verdict);
  }

  /** Inizia una mia chiamata verso `fingerprint`. */
  start(fingerprint) {
    this._settle(false);
    this._reset(fingerprint);
  }

  /** La chiamata è finita senza collegamento (annullata, scaduta, errore). */
  stop() {
    this._settle(false);
    this._reset(null);
  }

  /** Squillo autentico di un contatto. */
  ring(fingerprint) {
    if (!this.calling) return;
    if (fingerprint !== this.target) {
      this.otherAt = this.now();
      this._settle(false);
      return;
    }
    // un nuovo squillo = un nuovo tentativo del contatto, quindi un nuovo push
    this.matched = false;
    this._proof();
  }

  /** La chat con `fingerprint` si è aperta. */
  connected(fingerprint) {
    if (fingerprint !== this.target) { this.stop(); return; }
    this.calling = false;
    if (!this.matched) this._proof();
  }

  _proof() {
    this.proofAt = this.now();
    if (!this.waiters.size) return;
    this.matched = true;
    this.proofAt = 0;
    this._settle(true);
  }

  /** Vale la pena aspettare un verdetto? */
  get active() {
    return Boolean(this.target) && (this.calling || this._fresh());
  }

  _fresh() {
    return this.proofAt > 0 && this.now() - this.proofAt <= PROOF_VALID_MS;
  }

  /** È arrivato un push: è del contatto che sta rispondendo a me? */
  async isAnswer(waitMs = ANSWER_WAIT_MS) {
    if (!this.active) return false;
    if (this.otherAt && this.now() - this.otherAt <= OTHER_VALID_MS) return false;
    if (this._fresh()) {
      this.matched = true;
      this.proofAt = 0;    // una prova vale per un solo push
      return true;
    }
    if (this.matched) return false;
    return new Promise((resolve) => {
      const done = (verdict) => {
        clearTimeout(timer);
        this.waiters.delete(done);
        resolve(verdict);
      };
      const timer = setTimeout(() => done(false), waitMs);
      this.waiters.add(done);
    });
  }
}
