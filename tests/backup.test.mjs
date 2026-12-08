import assert from 'node:assert/strict';
import {
  validateBackupPassword, encryptBackupPayload, decryptBackupPayload,
} from '../public/js/store/backup.js';

let pass = 0;
async function check(name, fn) {
  await fn();
  console.log('  ok - ' + name);
  pass++;
}

await check('validateBackupPassword: enforces all 5 criteria', async () => {
  assert.equal(validateBackupPassword('Short1!').ok, false);
  assert.equal(validateBackupPassword('alllowercase1!').ok, false);
  assert.equal(validateBackupPassword('ALLUPPERCASE1!').ok, false);
  assert.equal(validateBackupPassword('NoDigitsHere!').ok, false);
  assert.equal(validateBackupPassword('NoSymbol1234').ok, false);
  assert.equal(validateBackupPassword('Str0ng!Pass99').ok, true);
});

await check('encrypt/decrypt round-trip with valid password', async () => {
  const payload = {
    v: 1,
    alias: 'Uriel-SG',
    contacts: [{ alias: 'Bob', fingerprint: 'abcd' }],
    history: { abcd: [{ id: '1', t: 'm', out: true, text: 'ciao' }] },
  };
  const encText = await encryptBackupPayload(payload, 'Str0ng!Pass99', { iterations: 100000 });
  assert.ok(!encText.includes('Uriel-SG'));
  assert.ok(!encText.includes('ciao'));
  const dec = await decryptBackupPayload(encText, 'Str0ng!Pass99');
  assert.deepEqual(dec, payload);
});

await check('decrypt rejects wrong password and tampered ciphertext', async () => {
  const encText = await encryptBackupPayload({ v: 1, alias: 'A' }, 'Str0ng!Pass99', { iterations: 100000 });
  await assert.rejects(() => decryptBackupPayload(encText, 'Wr0ng!Pass99'), /password errata/);
  const tampered = encText.replace('"ct":"', '"ct":"A');
  await assert.rejects(() => decryptBackupPayload(tampered, 'Str0ng!Pass99'));
});

console.log(`\nbackup: ${pass} passati, 0 falliti`);
