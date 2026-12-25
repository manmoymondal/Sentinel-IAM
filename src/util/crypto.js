import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';
import argon2 from 'argon2';
export const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 19_456,
  timeCost: 2,
  parallelism: 1,
};
export async function hashPassword(password) {
  return argon2.hash(password, ARGON2_OPTIONS);
}
export async function verifyPassword(hash, password) {
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false;
  }
}
let dummyHashPromise;
/** Used for non-existent accounts so login timing is closer to constant. */
export async function getDummyPasswordHash() {
  dummyHashPromise ??= hashPassword('sentinel-dummy-password-not-used-for-login');
  return dummyHashPromise;
}
export function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex');
}
export function randomToken(bytes = 32) {
  return randomBytes(bytes).toString('base64url');
}
export function normalizeEmail(email) {
  return email.trim().toLowerCase();
}
export function timingSafeEqualStrings(a, b) {
  const ba = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ba.length !== bb.length) return false;
  return timingSafeEqual(ba, bb);
}
export function encryptAes256Gcm(plaintext, key) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return [
    'v1',
    iv.toString('base64url'),
    authTag.toString('base64url'),
    ciphertext.toString('base64url'),
  ].join('.');
}
export function decryptAes256Gcm(payload, key) {
  const parts = payload.split('.');
  if (parts.length !== 4 || parts[0] !== 'v1') throw new Error('Unsupported encrypted value');
  const iv = Buffer.from(parts[1], 'base64url');
  const authTag = Buffer.from(parts[2], 'base64url');
  const ciphertext = Buffer.from(parts[3], 'base64url');
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
}
