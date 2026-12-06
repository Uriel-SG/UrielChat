/**
 * Genera un certificato self-signed per lo sviluppo locale.
 * Richiede openssl nel PATH (incluso in Git per Windows e su tutti i Unix).
 * Output: certs/localhost.pem + certs/localhost-key.pem
 * Il certificato copre localhost e 127.0.0.1 (SAN).
 */
import { execFileSync } from 'node:child_process';
import { mkdirSync, existsSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const certsDir = join(root, 'certs');
const cert = join(certsDir, 'localhost.pem');
const key = join(certsDir, 'localhost-key.pem');

if (existsSync(cert) && existsSync(key)) {
  console.log('Certificati già presenti:', cert);
  process.exit(0);
}

mkdirSync(certsDir, { recursive: true });

// config minima self-contained: ignora OPENSSL_CONF di sistema (spesso rotto)
const confPath = join(certsDir, 'openssl.cnf');
writeFileSync(confPath, [
  '[req]',
  'distinguished_name = dn',
  'x509_extensions = v3',
  'prompt = no',
  '',
  '[dn]',
  'CN = UrielChat-localhost',
  'O = UrielChat Dev',
  '',
  '[v3]',
  'subjectAltName = DNS:localhost,IP:127.0.0.1,IP:::1',
  'keyUsage = digitalSignature, keyEncipherment',
  'extendedKeyUsage = serverAuth',
  'basicConstraints = CA:FALSE',
  '',
].join('\n'));

const args = [
  'req', '-x509', '-newkey', 'rsa:2048', '-sha256', '-nodes',
  '-days', '825',
  '-keyout', key,
  '-out', cert,
  '-config', confPath,
];

try {
  execFileSync('openssl', args, { stdio: 'inherit', shell: false });
  console.log('\nCertificati generati:');
  console.log('  cert:', cert);
  console.log('  key: ', key);
  console.log('\nIl browser mostrerà un avviso: accetta il rischio una volta sola.');
  console.log('(Self-signed per sviluppo locale: NON usare in produzione.)');
} catch (err) {
  console.error('openssl non trovato o errore:', err.message);
  console.error('Su Windows: installa Git (include openssl) o OpenSSL per Windows.');
  process.exit(1);
}
