import { randomUUID } from 'node:crypto';
import type { Response } from 'express';
import type { PoolClient } from 'pg';
import type { AppConfig } from '../config.js';
import type { Runtime } from '../runtime.js';
import { randomToken, sha256Hex } from '../util/crypto.js';
import { AppError } from '../util/errors.js';
import { signAccessToken } from './tokens.js';
import { blocklistKey } from './middleware.js';

export interface SessionRow {
  id: string;
  user_id: string;
  auth_time: Date;
  amr: string[];
  ip: string | null;
  user_agent: string | null;
  created_at: Date;
  last_used_at: Date;
  expires_at: Date;
  revoked_at: Date | null;
  revoked_reason: string | null;
}

export interface RefreshTokenRow {
  id: string;
  session_id: string;
  token_hash: string;
  parent_id: string | null;
  replaced_by_id: string | null;
  issued_at: Date;
  expires_at: Date;
  used_at: Date | null;
  revoked_at: Date | null;
}

export function setRefreshCookie(res: Response, token: string, config: AppConfig): void {
  res.cookie(config.cookieName, token, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: config.cookieSameSite,
    path: config.cookiePath,
    maxAge: config.refreshTokenTtlSec * 1000,
  });
}

export function clearRefreshCookie(res: Response, config: AppConfig): void {
  res.clearCookie(config.cookieName, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: config.cookieSameSite,
    path: config.cookiePath,
  });
}

export interface CreateSessionInput {
  userId: string;
  amr: string[];
  authTime: Date;
  ip: string | null;
  userAgent: string | null;
  refreshTokenTtlSec: number;
}

export async function createSessionAndRefreshToken(
  client: PoolClient,
  input: CreateSessionInput,
): Promise<{ sessionId: string; refreshToken: string; refreshTokenId: string; expiresAt: Date }> {
  const sessionId = randomUUID();
  const now = new Date();
  const expiresAt = new Date(now.getTime() + input.refreshTokenTtlSec * 1000);

  await client.query(
    `INSERT INTO sessions (id, user_id, auth_time, amr, ip, user_agent, created_at, last_used_at, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $7, $8)`,
    [sessionId, input.userId, input.authTime, input.amr, input.ip, input.userAgent, now, expiresAt],
  );

  const refreshToken = randomToken(32);
  const refreshTokenId = randomUUID();
  await client.query(
    `INSERT INTO refresh_tokens (id, session_id, token_hash, issued_at, expires_at)
     VALUES ($1, $2, $3, $4, $5)`,
    [refreshTokenId, sessionId, sha256Hex(refreshToken), now, expiresAt],
  );

  return { sessionId, refreshToken, refreshTokenId, expiresAt };
}

export async function signAccessTokenForSession(
  runtime: Runtime,
  session: { user_id: string; id: string; auth_time: Date; amr: string[] },
): Promise<{ token: string; expiresIn: number; authTime: number; amr: string[] }> {
  const authTime = Math.floor(new Date(session.auth_time).getTime() / 1000);
  const signed = await signAccessToken(runtime.signing, runtime.config, {
    userId: session.user_id,
    sessionId: session.id,
    amr: session.amr,
    authTime,
  });
  return { token: signed.token, expiresIn: signed.expiresIn, authTime, amr: session.amr };
}

/** Revokes every refresh token in the session's family and blocks its access tokens. */
export async function revokeSessionFamily(
  client: PoolClient,
  sessionId: string,
  reason: string,
): Promise<{ userId: string; changed: boolean } | null> {
  const now = new Date();
  const sessionResult = await client.query<SessionRow>(
    'SELECT * FROM sessions WHERE id = $1 FOR UPDATE',
    [sessionId],
  );
  const session = sessionResult.rows[0];
  if (!session) return null;
  const changed = session.revoked_at === null;
  if (changed) {
    await client.query(
      'UPDATE sessions SET revoked_at = $1, revoked_reason = $2 WHERE id = $3',
      [now, reason, sessionId],
    );
    await client.query(
      'UPDATE refresh_tokens SET revoked_at = $1 WHERE session_id = $2 AND revoked_at IS NULL',
      [now, sessionId],
    );
  }
  return { userId: session.user_id, changed };
}

export async function blocklistSession(runtime: Runtime, sessionId: string): Promise<void> {
  await runtime.redis.set(blocklistKey(sessionId), '1', 'EX', runtime.config.accessTokenTtlSec + 60);
}

export interface LoginFailureLimiter {
  assertAllowed(key: string): Promise<void>;
  recordFailure(key: string): Promise<void>;
  clear(key: string): Promise<void>;
}

const INCR_WITH_TTL_LUA = `
local c = redis.call('INCR', KEYS[1])
if c == 1 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
return c
`;

export function createLoginLimiter(runtime: Runtime): LoginFailureLimiter {
  const { redis, config } = runtime;
  return {
    async assertAllowed(key: string): Promise<void> {
      const count = Number((await redis.get(key)) ?? 0);
      if (count >= config.loginMaxFailures) {
        const ttl = await redis.ttl(key);
        const retryAfter = Math.max(ttl, 1);
        throw new AppError(429, 'too_many_attempts', 'Too many failed attempts; try again later', {
          headers: { 'Retry-After': String(retryAfter) },
        });
      }
    },
    async recordFailure(key: string): Promise<void> {
      await redis.eval(INCR_WITH_TTL_LUA, 1, key, String(config.loginFailureWindowSec));
    },
    async clear(key: string): Promise<void> {
      await redis.del(key);
    },
  };
}
