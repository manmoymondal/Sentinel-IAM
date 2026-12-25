import { randomUUID } from 'node:crypto';
import { randomToken, sha256Hex } from '../util/crypto.js';
import { AppError } from '../util/errors.js';
import { signAccessToken } from './tokens.js';
import { blocklistKey } from './middleware.js';
export function setRefreshCookie(res, token, config) {
  res.cookie(config.cookieName, token, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: config.cookieSameSite,
    path: config.cookiePath,
    maxAge: config.refreshTokenTtlSec * 1000,
  });
}
export function clearRefreshCookie(res, config) {
  res.clearCookie(config.cookieName, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: config.cookieSameSite,
    path: config.cookiePath,
  });
}
export async function createSessionAndRefreshToken(client, input) {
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
export async function signAccessTokenForSession(runtime, session) {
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
export async function revokeSessionFamily(client, sessionId, reason) {
  const now = new Date();
  const sessionResult = await client.query('SELECT * FROM sessions WHERE id = $1 FOR UPDATE', [
    sessionId,
  ]);
  const session = sessionResult.rows[0];
  if (!session) return null;
  const changed = session.revoked_at === null;
  if (changed) {
    await client.query('UPDATE sessions SET revoked_at = $1, revoked_reason = $2 WHERE id = $3', [
      now,
      reason,
      sessionId,
    ]);
    await client.query(
      'UPDATE refresh_tokens SET revoked_at = $1 WHERE session_id = $2 AND revoked_at IS NULL',
      [now, sessionId],
    );
  }
  return { userId: session.user_id, changed };
}
export async function blocklistSession(runtime, sessionId) {
  await runtime.redis.set(
    blocklistKey(sessionId),
    '1',
    'EX',
    runtime.config.accessTokenTtlSec + 60,
  );
}
const INCR_WITH_TTL_LUA = `
local c = redis.call('INCR', KEYS[1])
if c == 1 then
  redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
return c
`;
export function createLoginLimiter(runtime) {
  const { redis, config } = runtime;
  return {
    async assertAllowed(key) {
      const count = Number((await redis.get(key)) ?? 0);
      if (count >= config.loginMaxFailures) {
        const ttl = await redis.ttl(key);
        const retryAfter = Math.max(ttl, 1);
        throw new AppError(429, 'too_many_attempts', 'Too many failed attempts; try again later', {
          headers: { 'Retry-After': String(retryAfter) },
        });
      }
    },
    async recordFailure(key) {
      await redis.eval(INCR_WITH_TTL_LUA, 1, key, String(config.loginFailureWindowSec));
    },
    async clear(key) {
      await redis.del(key);
    },
  };
}
