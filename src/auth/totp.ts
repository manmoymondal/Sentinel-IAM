import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import type { Pool } from 'pg';
import { AppError } from '../util/errors.js';
import { decryptAes256Gcm, encryptAes256Gcm } from '../util/crypto.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export const TOTP_PERIOD_SEC = 30;
export const TOTP_DIGITS = 6;

export function base32Encode(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return output;
}

export function base32Decode(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/=+$/g, '').replace(/\s+/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx === -1) throw new Error('Invalid base32 character');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(): Buffer {
  return randomBytes(20);
}

export function totpStepAt(nowMs: number = Date.now()): number {
  return Math.floor(nowMs / 1000 / TOTP_PERIOD_SEC);
}

/** RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30 second period). */
export function generateTotpCode(secret: Buffer, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', secret).update(counter).digest();
  const offset = digest[digest.length - 1]! & 0x0f;
  const binary =
    ((digest[offset]! & 0x7f) << 24) |
    ((digest[offset + 1]! & 0xff) << 16) |
    ((digest[offset + 2]! & 0xff) << 8) |
    (digest[offset + 3]! & 0xff);
  return String(binary % 10 ** TOTP_DIGITS).padStart(TOTP_DIGITS, '0');
}

export function findMatchingTotpStep(
  secret: Buffer,
  code: string,
  options?: { nowMs?: number; window?: number },
): number | null {
  if (!/^\d{6}$/.test(code)) return null;
  const nowMs = options?.nowMs ?? Date.now();
  const window = options?.window ?? 1;
  const current = totpStepAt(nowMs);
  const provided = Buffer.from(code, 'utf8');
  for (let delta = -window; delta <= window; delta += 1) {
    const step = current + delta;
    if (step < 0) continue;
    const expected = Buffer.from(generateTotpCode(secret, step), 'utf8');
    if (expected.length === provided.length && timingSafeEqual(expected, provided)) {
      return step;
    }
  }
  return null;
}

export function totpUri(issuer: string, accountName: string, secretBase32: string): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(accountName)}`;
  const params = new URLSearchParams({
    secret: secretBase32,
    issuer,
    algorithm: 'SHA1',
    digits: String(TOTP_DIGITS),
    period: String(TOTP_PERIOD_SEC),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}

function decryptSecret(encrypted: string, totpKey: Buffer): Buffer {
  return Buffer.from(decryptAes256Gcm(encrypted, totpKey), 'base64');
}

interface TotpRow {
  user_id: string;
  encrypted_secret: string;
  enabled: boolean;
  last_used_step: string | null;
}

export async function isTotpEnabled(pool: Pool, userId: string): Promise<boolean> {
  const result = await pool.query<{ enabled: boolean }>(
    'SELECT enabled FROM user_totp WHERE user_id = $1',
    [userId],
  );
  return result.rows[0]?.enabled === true;
}

export async function setupTotp(
  pool: Pool,
  totpKey: Buffer,
  userId: string,
  accountName: string,
  issuer: string,
): Promise<{ secret: string; otpauthUrl: string }> {
  const existing = await pool.query<TotpRow>('SELECT * FROM user_totp WHERE user_id = $1', [userId]);
  if (existing.rows[0]?.enabled) {
    throw new AppError(409, 'totp_already_enabled', 'TOTP is already enabled for this account');
  }

  const secret = generateTotpSecret();
  const encrypted = encryptAes256Gcm(secret.toString('base64'), totpKey);
  await pool.query(
    `INSERT INTO user_totp (user_id, encrypted_secret, enabled, last_used_step, created_at, enabled_at)
     VALUES ($1, $2, FALSE, NULL, now(), NULL)
     ON CONFLICT (user_id) DO UPDATE
       SET encrypted_secret = EXCLUDED.encrypted_secret,
           enabled = FALSE,
           last_used_step = NULL,
           created_at = now(),
           enabled_at = NULL`,
    [userId, encrypted],
  );

  const secretBase32 = base32Encode(secret);
  return {
    secret: secretBase32,
    otpauthUrl: totpUri(issuer, accountName, secretBase32),
  };
}

export async function enableTotp(
  pool: Pool,
  totpKey: Buffer,
  userId: string,
  code: string,
  nowMs: number = Date.now(),
): Promise<void> {
  const result = await pool.query<TotpRow>('SELECT * FROM user_totp WHERE user_id = $1', [userId]);
  const row = result.rows[0];
  if (!row) throw new AppError(400, 'totp_not_setup', 'Start TOTP setup first');
  if (row.enabled) throw new AppError(409, 'totp_already_enabled', 'TOTP is already enabled');

  const secret = decryptSecret(row.encrypted_secret, totpKey);
  const step = findMatchingTotpStep(secret, code, { nowMs });
  if (step === null) throw new AppError(400, 'invalid_totp_code', 'The TOTP code is invalid');

  await pool.query(
    `UPDATE user_totp
     SET enabled = TRUE, enabled_at = now(), last_used_step = $2
     WHERE user_id = $1 AND enabled = FALSE`,
    [userId, step],
  );
}

export type TotpConsumeResult = 'ok' | 'not_enabled' | 'invalid' | 'reused';

/**
 * Verifies a TOTP code and atomically records its time step. A code from the same
 * or an earlier step can never be accepted twice, even under concurrent requests.
 */
export async function verifyAndConsumeTotp(
  pool: Pool,
  totpKey: Buffer,
  userId: string,
  code: string,
  nowMs: number = Date.now(),
): Promise<TotpConsumeResult> {
  const result = await pool.query<TotpRow>('SELECT * FROM user_totp WHERE user_id = $1', [userId]);
  const row = result.rows[0];
  if (!row || !row.enabled) return 'not_enabled';

  const secret = decryptSecret(row.encrypted_secret, totpKey);
  const step = findMatchingTotpStep(secret, code, { nowMs });
  if (step === null) return 'invalid';

  const updated = await pool.query(
    `UPDATE user_totp
     SET last_used_step = $2
     WHERE user_id = $1
       AND enabled = TRUE
       AND (last_used_step IS NULL OR last_used_step < $2)
     RETURNING user_id`,
    [userId, step],
  );
  return updated.rowCount === 1 ? 'ok' : 'reused';
}

export async function disableTotp(pool: Pool, totpKey: Buffer, userId: string, code: string): Promise<void> {
  const consumed = await verifyAndConsumeTotp(pool, totpKey, userId, code);
  if (consumed === 'not_enabled') throw new AppError(400, 'totp_not_enabled', 'TOTP is not enabled');
  if (consumed === 'reused') throw new AppError(400, 'totp_reused', 'This TOTP code was already used');
  if (consumed === 'invalid') throw new AppError(400, 'invalid_totp_code', 'The TOTP code is invalid');
  await pool.query('DELETE FROM user_totp WHERE user_id = $1', [userId]);
}
