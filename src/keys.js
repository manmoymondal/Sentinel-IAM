import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { chmod, mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { exportJWK, importJWK } from 'jose';
const ALG = 'ES256';
async function ensureDir(dir) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
}
async function writePrivateFile(file, content) {
  await writeFile(file, content, { mode: 0o600 });
  await chmod(file, 0o600);
}
async function loadOrCreateSigningKey(dir) {
  await ensureDir(dir);
  const file = path.join(dir, 'signing-key.json');
  let stored;
  try {
    stored = JSON.parse(await readFile(file, 'utf8'));
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  if (!stored) {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const kid = `k-${randomBytes(8).toString('base64url')}`;
    const privateJwk = await exportJWK(privateKey);
    const publicJwk = await exportJWK(publicKey);
    const record = {
      kid,
      privateJwk: { ...privateJwk, kid, alg: ALG, use: 'sig' },
      publicJwk: { ...publicJwk, kid, alg: ALG, use: 'sig' },
    };
    await writePrivateFile(file, JSON.stringify(record, null, 2));
    stored = record;
  }
  const kid = stored.kid;
  const privateKey = await importJWK(stored.privateJwk, ALG);
  const publicKey = await importJWK(stored.publicJwk, ALG);
  return {
    kid,
    privateKey,
    publicKey,
    publicJwk: { ...stored.publicJwk, kid, alg: ALG, use: 'sig' },
  };
}
function parseConfiguredKey(raw) {
  const trimmed = raw.trim();
  let key;
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    key = Buffer.from(trimmed, 'hex');
  } else {
    key = Buffer.from(trimmed, 'base64');
  }
  if (key.length !== 32) throw new Error('TOTP encryption key must be exactly 32 bytes');
  return key;
}
async function loadOrCreateTotpKey(config) {
  if (config.totpEncryptionKey) return parseConfiguredKey(config.totpEncryptionKey);
  await ensureDir(config.signingKeysDir);
  const file = path.join(config.signingKeysDir, 'totp-encryption.key');
  try {
    return parseConfiguredKey(await readFile(file, 'utf8'));
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  const key = randomBytes(32);
  await writePrivateFile(file, key.toString('base64'));
  return key;
}
export async function loadKeyMaterial(config) {
  const signing = await loadOrCreateSigningKey(config.signingKeysDir);
  const totpKey = await loadOrCreateTotpKey(config);
  return { signing, totpKey };
}
export function publicJwks(signing) {
  return {
    keys: [
      {
        ...signing.publicJwk,
        kid: signing.kid,
        alg: ALG,
        use: 'sig',
      },
    ],
  };
}
