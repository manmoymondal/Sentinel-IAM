import { randomUUID } from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import type { Runtime } from '../runtime.js';
import { withTransaction, isPgError } from '../db.js';
import { AppError } from '../util/errors.js';
import {
  getDummyPasswordHash,
  hashPassword,
  normalizeEmail,
  randomToken,
  sha256Hex,
  verifyPassword,
} from '../util/crypto.js';
import { appendAudit } from '../audit/chain.js';
import {
  clientInfo,
  enforceStepUp,
  requireAuth,
} from './middleware.js';
import {
  blocklistSession,
  clearRefreshCookie,
  createLoginLimiter,
  createSessionAndRefreshToken,
  revokeSessionFamily,
  setRefreshCookie,
  signAccessTokenForSession,
  type RefreshTokenRow,
  type SessionRow,
} from './sessions.js';
import { signAccessToken } from './tokens.js';
import {
  disableTotp,
  enableTotp,
  isTotpEnabled,
  setupTotp,
  verifyAndConsumeTotp,
} from './totp.js';

interface UserRow {
  id: string;
  email: string;
  password_hash: string;
  display_name: string | null;
  created_at: Date;
}

const registerSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(12).max(128),
  displayName: z.string().trim().min(1).max(100).optional(),
});

const loginSchema = z.object({
  email: z.string().trim().toLowerCase().min(3).max(254),
  password: z.string().min(1).max(256),
  totpCode: z.string().regex(/^\d{6}$/).optional(),
});

const totpCodeSchema = z.object({
  code: z.string().regex(/^\d{6}$/),
});

const stepUpSchema = z
  .object({
    password: z.string().min(1).max(256).optional(),
    totpCode: z.string().regex(/^\d{6}$/).optional(),
  })
  .refine((value) => value.password !== undefined || value.totpCode !== undefined, {
    message: 'Provide a password or a TOTP code',
  });

function publicUser(user: { id: string; email: string; display_name: string | null }) {
  return { id: user.id, email: user.email, displayName: user.display_name };
}

function loginFailureKey(email: string): string {
  return `auth:login:fail:${email}`;
}

function stepUpFailureKey(userId: string): string {
  return `auth:stepup:fail:${userId}`;
}

function sessionJson(session: SessionRow, currentSessionId?: string) {
  return {
    id: session.id,
    current: currentSessionId !== undefined ? session.id === currentSessionId : undefined,
    amr: session.amr,
    authTime: new Date(session.auth_time).toISOString(),
    createdAt: new Date(session.created_at).toISOString(),
    lastUsedAt: new Date(session.last_used_at).toISOString(),
    expiresAt: new Date(session.expires_at).toISOString(),
    revokedAt: session.revoked_at ? new Date(session.revoked_at).toISOString() : null,
    revokedReason: session.revoked_reason,
    ip: session.ip,
    userAgent: session.user_agent,
  };
}

type RefreshOutcome =
  | {
      kind: 'ok';
      rawToken: string;
      session: SessionRow;
    }
  | { kind: 'in_progress' }
  | { kind: 'reuse'; sessionId: string }
  | { kind: 'invalid' };

export function createAuthRouter(runtime: Runtime): Router {
  const router = Router();
  const { pool, redis, config } = runtime;
  const auth = requireAuth(runtime);
  const limiter = createLoginLimiter(runtime);

  // ---------------------------------------------------------------- register
  router.post('/register', async (req: Request, res: Response) => {
    const body = registerSchema.parse(req.body);
    const email = normalizeEmail(body.email);

    const existing = await pool.query('SELECT 1 FROM users WHERE lower(email) = lower($1)', [email]);
    if ((existing.rowCount ?? 0) > 0) {
      throw new AppError(409, 'email_taken', 'An account with this email already exists');
    }

    const passwordHash = await hashPassword(body.password);
    const info = clientInfo(req);
    let user: UserRow;
    try {
      user = await withTransaction(pool, async (client) => {
        const inserted = await client.query<UserRow>(
          `INSERT INTO users (email, password_hash, display_name)
           VALUES ($1, $2, $3)
           RETURNING *`,
          [email, passwordHash, body.displayName ?? null],
        );
        const created = inserted.rows[0]!;
        await appendAudit(
          pool,
          {
            actorType: 'user',
            actorId: created.id,
            action: 'auth.register',
            resourceType: 'user',
            resourceId: created.id,
            metadata: { email: created.email },
            ...info,
          },
          client,
        );
        return created;
      });
    } catch (err) {
      if (isPgError(err, '23505')) {
        throw new AppError(409, 'email_taken', 'An account with this email already exists');
      }
      throw err;
    }

    res.status(201).json({ user: publicUser(user) });
  });

  // ------------------------------------------------------------------- login
  router.post('/login', async (req: Request, res: Response) => {
    const body = loginSchema.parse(req.body);
    const email = normalizeEmail(body.email);
    const failKey = loginFailureKey(email);
    await limiter.assertAllowed(failKey);

    const found = await pool.query<UserRow>('SELECT * FROM users WHERE lower(email) = lower($1)', [email]);
    const user = found.rows[0];
    const passwordHash = user?.password_hash ?? (await getDummyPasswordHash());
    const passwordOk = await verifyPassword(passwordHash, body.password);

    if (!user || !passwordOk) {
      await limiter.recordFailure(failKey);
      throw new AppError(401, 'invalid_credentials', 'Invalid email or password');
    }

    const totpEnabled = await isTotpEnabled(pool, user.id);
    let amr = ['pwd'];
    if (totpEnabled) {
      if (!body.totpCode) {
        throw new AppError(401, 'totp_required', 'A TOTP code is required for this account');
      }
      const result = await verifyAndConsumeTotp(pool, runtime.totpKey, user.id, body.totpCode);
      if (result !== 'ok') {
        await limiter.recordFailure(failKey);
        if (result === 'reused') {
          throw new AppError(401, 'totp_reused', 'This TOTP code was already used');
        }
        throw new AppError(401, 'invalid_totp', 'Invalid TOTP code');
      }
      amr = ['pwd', 'otp'];
    }

    await limiter.clear(failKey);

    const authTime = new Date();
    const info = clientInfo(req);
    const created = await withTransaction(pool, async (client) => {
      const session = await createSessionAndRefreshToken(client, {
        userId: user.id,
        amr,
        authTime,
        ip: info.ip,
        userAgent: info.userAgent,
        refreshTokenTtlSec: config.refreshTokenTtlSec,
      });
      await appendAudit(
        pool,
        {
          actorType: 'user',
          actorId: user.id,
          action: 'auth.login',
          resourceType: 'session',
          resourceId: session.sessionId,
          metadata: { method: 'password', amr },
          ...info,
        },
        client,
      );
      return session;
    });

    const access = await signAccessToken(runtime.signing, config, {
      userId: user.id,
      sessionId: created.sessionId,
      amr,
      authTime: Math.floor(authTime.getTime() / 1000),
    });
    setRefreshCookie(res, created.refreshToken, config);
    res.json({
      accessToken: access.token,
      tokenType: 'Bearer',
      expiresIn: access.expiresIn,
      authTime: Math.floor(authTime.getTime() / 1000),
      amr,
      sessionId: created.sessionId,
      user: publicUser(user),
    });
  });

  // ----------------------------------------------------------------- refresh
  router.post('/refresh', async (req: Request, res: Response) => {
    const arrivedAt = new Date();
    const cookies = (req.cookies ?? {}) as Record<string, unknown>;
    const rawToken = cookies[config.cookieName];
    if (typeof rawToken !== 'string' || rawToken.length === 0) {
      throw new AppError(401, 'refresh_token_missing', 'Refresh cookie is missing');
    }

    const tokenHash = sha256Hex(rawToken);
    const info = clientInfo(req);

    const outcome = await withTransaction(pool, async (client): Promise<RefreshOutcome> => {
      const tokenResult = await client.query<RefreshTokenRow>(
        'SELECT * FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE',
        [tokenHash],
      );
      const token = tokenResult.rows[0];
      if (!token) return { kind: 'invalid' };

      const sessionResult = await client.query<SessionRow>(
        'SELECT * FROM sessions WHERE id = $1 FOR UPDATE',
        [token.session_id],
      );
      const session = sessionResult.rows[0];
      if (!session) return { kind: 'invalid' };

      const now = new Date();
      if (session.revoked_at !== null) return { kind: 'invalid' };
      if (new Date(session.expires_at) <= now) return { kind: 'invalid' };
      if (token.revoked_at !== null) return { kind: 'invalid' };
      if (new Date(token.expires_at) <= now) return { kind: 'invalid' };

      if (token.used_at !== null) {
        let replacement: RefreshTokenRow | undefined;
        if (token.replaced_by_id) {
          const replacementResult = await client.query<RefreshTokenRow>(
            'SELECT * FROM refresh_tokens WHERE id = $1',
            [token.replaced_by_id],
          );
          replacement = replacementResult.rows[0];
        }

        const usedAtMs = new Date(token.used_at).getTime();
        const replacementActive =
          replacement !== undefined &&
          replacement.used_at === null &&
          replacement.revoked_at === null &&
          new Date(replacement.expires_at) > now;

        // Two tabs raced: the loser arrived before/while the winner rotated the token.
        // Return 409 without revoking so the winning tab's new cookie can be used on retry.
        const arrivedDuringRotation =
          arrivedAt.getTime() <= usedAtMs + config.refreshConcurrencyWindowMs;
        if (replacementActive && arrivedDuringRotation) {
          return { kind: 'in_progress' };
        }

        // Replay of an already-used token (or a revived branch): burn the whole family.
        await client.query(
          `UPDATE sessions SET revoked_at = $1, revoked_reason = 'refresh_token_reuse' WHERE id = $2`,
          [now, session.id],
        );
        await client.query(
          `UPDATE refresh_tokens SET revoked_at = $1 WHERE session_id = $2 AND revoked_at IS NULL`,
          [now, session.id],
        );
        await appendAudit(
          pool,
          {
            actorType: 'user',
            actorId: session.user_id,
            action: 'auth.refresh_reuse_detected',
            resourceType: 'session',
            resourceId: session.id,
            metadata: {
              severity: 'high',
              sessionId: session.id,
              replayedTokenId: token.id,
            },
            ...info,
          },
          client,
        );
        return { kind: 'reuse', sessionId: session.id };
      }

      const nowRaw = randomToken(32);
      const newTokenId = randomUUID();
      await client.query(
        `INSERT INTO refresh_tokens (id, session_id, token_hash, parent_id, issued_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [newTokenId, session.id, sha256Hex(nowRaw), token.id, now, session.expires_at],
      );
      await client.query(
        'UPDATE refresh_tokens SET used_at = $1, replaced_by_id = $2 WHERE id = $3',
        [now, newTokenId, token.id],
      );
      await client.query('UPDATE sessions SET last_used_at = $1 WHERE id = $2', [now, session.id]);

      await appendAudit(
        pool,
        {
          actorType: 'user',
          actorId: session.user_id,
          action: 'auth.refresh',
          resourceType: 'session',
          resourceId: session.id,
          metadata: { rotatedFromTokenId: token.id, rotatedToTokenId: newTokenId },
          ...info,
        },
        client,
      );

      return { kind: 'ok', rawToken: nowRaw, session };
    });

    if (outcome.kind === 'invalid') {
      clearRefreshCookie(res, config);
      throw new AppError(401, 'invalid_refresh_token', 'Refresh token is invalid or expired');
    }
    if (outcome.kind === 'in_progress') {
      throw new AppError(409, 'refresh_in_progress', 'Token rotation is already in progress; retry');
    }
    if (outcome.kind === 'reuse') {
      await blocklistSession(runtime, outcome.sessionId);
      clearRefreshCookie(res, config);
      throw new AppError(401, 'refresh_token_reuse', 'Refresh token reuse detected; session revoked');
    }

    const access = await signAccessTokenForSession(runtime, outcome.session);
    setRefreshCookie(res, outcome.rawToken, config);
    res.json({
      accessToken: access.token,
      tokenType: 'Bearer',
      expiresIn: access.expiresIn,
      authTime: access.authTime,
      amr: access.amr,
      sessionId: outcome.session.id,
    });
  });

  // ------------------------------------------------------------------ logout
  router.post('/logout', auth, async (req: Request, res: Response) => {
    const authCtx = req.auth!;
    const info = clientInfo(req);
    await withTransaction(pool, async (client) => {
      const sessionResult = await client.query<SessionRow>(
        'SELECT * FROM sessions WHERE id = $1 AND user_id = $2 FOR UPDATE',
        [authCtx.sessionId, authCtx.userId],
      );
      const session = sessionResult.rows[0];
      if (!session) return;
      if (session.revoked_at === null) {
        await client.query(
          `UPDATE sessions SET revoked_at = now(), revoked_reason = 'logout' WHERE id = $1`,
          [session.id],
        );
        await client.query(
          'UPDATE refresh_tokens SET revoked_at = now() WHERE session_id = $1 AND revoked_at IS NULL',
          [session.id],
        );
        await appendAudit(
          pool,
          {
            actorType: 'user',
            actorId: authCtx.userId,
            action: 'auth.logout',
            resourceType: 'session',
            resourceId: session.id,
            metadata: {},
            ...info,
          },
          client,
        );
      }
    });
    await blocklistSession(runtime, authCtx.sessionId);
    clearRefreshCookie(res, config);
    res.json({ ok: true });
  });

  // ---------------------------------------------------------------- sessions
  router.get('/sessions', auth, async (req: Request, res: Response) => {
    const authCtx = req.auth!;
    const result = await pool.query<SessionRow>(
      'SELECT * FROM sessions WHERE user_id = $1 ORDER BY created_at DESC',
      [authCtx.userId],
    );
    res.json({ sessions: result.rows.map((row) => sessionJson(row, authCtx.sessionId)) });
  });

  router.delete('/sessions/:sessionId', auth, async (req: Request, res: Response) => {
    const authCtx = req.auth!;
    const sessionId = String(req.params.sessionId);
    const info = clientInfo(req);
    const revoked = await withTransaction(pool, async (client) => {
      const result = await revokeSessionFamily(client, sessionId, 'user_revoked');
      if (!result) return null;
      const ownerCheck = await client.query<{ user_id: string }>(
        'SELECT user_id FROM sessions WHERE id = $1',
        [sessionId],
      );
      if (ownerCheck.rows[0]?.user_id !== authCtx.userId) {
        // Roll back the revoke we just performed: never let one user revoke another's session.
        throw new AppError(404, 'session_not_found', 'Session not found');
      }
      if (result.changed) {
        await appendAudit(
          pool,
          {
            actorType: 'user',
            actorId: authCtx.userId,
            action: 'session.revoked',
            resourceType: 'session',
            resourceId: sessionId,
            metadata: { reason: 'user_revoked' },
            ...info,
          },
          client,
        );
      }
      return result;
    });

    if (!revoked) throw new AppError(404, 'session_not_found', 'Session not found');
    await blocklistSession(runtime, sessionId);
    res.json({ revoked: true });
  });

  // ---------------------------------------------------------------- step-up
  router.post('/step-up', auth, async (req: Request, res: Response) => {
    const authCtx = req.auth!;
    const body = stepUpSchema.parse(req.body);
    const failKey = stepUpFailureKey(authCtx.userId);
    await limiter.assertAllowed(failKey);

    const userResult = await pool.query<UserRow>('SELECT * FROM users WHERE id = $1', [authCtx.userId]);
    const user = userResult.rows[0];
    if (!user) throw new AppError(401, 'invalid_token', 'Account no longer exists');

    const totpEnabled = await isTotpEnabled(pool, user.id);
    let factorAmr: string[];
    if (totpEnabled) {
      if (!body.totpCode) {
        throw new AppError(401, 'totp_required', 'A TOTP code is required to verify again');
      }
      const result = await verifyAndConsumeTotp(pool, runtime.totpKey, user.id, body.totpCode);
      if (result !== 'ok') {
        await limiter.recordFailure(failKey);
        if (result === 'reused') throw new AppError(401, 'totp_reused', 'This TOTP code was already used');
        throw new AppError(401, 'invalid_totp', 'Invalid TOTP code');
      }
      factorAmr = ['otp'];
    } else {
      if (!body.password || !(await verifyPassword(user.password_hash, body.password))) {
        await limiter.recordFailure(failKey);
        throw new AppError(401, 'invalid_credentials', 'Invalid credentials');
      }
      factorAmr = ['pwd'];
    }
    await limiter.clear(failKey);

    const info = clientInfo(req);
    const now = new Date();
    const updated = await withTransaction(pool, async (client) => {
      const sessionResult = await client.query<SessionRow>(
        'SELECT * FROM sessions WHERE id = $1 AND user_id = $2 FOR UPDATE',
        [authCtx.sessionId, authCtx.userId],
      );
      const session = sessionResult.rows[0];
      if (!session || session.revoked_at !== null || new Date(session.expires_at) <= now) {
        throw new AppError(401, 'session_revoked', 'Session is no longer active');
      }
      const amr = Array.from(new Set([...session.amr, ...factorAmr])).sort();
      const updateResult = await client.query<SessionRow>(
        `UPDATE sessions
         SET auth_time = $1, amr = $2, last_used_at = $3
         WHERE id = $4
         RETURNING *`,
        [now, amr, now, session.id],
      );
      const fresh = updateResult.rows[0]!;
      await appendAudit(
        pool,
        {
          actorType: 'user',
          actorId: authCtx.userId,
          action: 'auth.step_up',
          resourceType: 'session',
          resourceId: session.id,
          metadata: { method: totpEnabled ? 'totp' : 'password', amr },
          ...info,
        },
        client,
      );
      return fresh;
    });

    const access = await signAccessTokenForSession(runtime, updated);
    res.json({
      accessToken: access.token,
      tokenType: 'Bearer',
      expiresIn: access.expiresIn,
      authTime: access.authTime,
      amr: access.amr,
    });
  });

  // -------------------------------------------------------------------- TOTP
  router.post('/totp/setup', auth, async (req: Request, res: Response) => {
    const authCtx = req.auth!;
    const userResult = await pool.query<UserRow>('SELECT * FROM users WHERE id = $1', [authCtx.userId]);
    const user = userResult.rows[0];
    if (!user) throw new AppError(401, 'invalid_token', 'Account no longer exists');

    const result = await setupTotp(pool, runtime.totpKey, user.id, user.email, config.totpIssuer);
    const info = clientInfo(req);
    await appendAudit(pool, {
      actorType: 'user',
      actorId: user.id,
      action: 'auth.totp_setup',
      resourceType: 'user',
      resourceId: user.id,
      metadata: {},
      ...info,
    });
    res.json(result);
  });

  router.post('/totp/enable', auth, async (req: Request, res: Response) => {
    const authCtx = req.auth!;
    const body = totpCodeSchema.parse(req.body);
    await enableTotp(pool, runtime.totpKey, authCtx.userId, body.code);
    const info = clientInfo(req);
    await appendAudit(pool, {
      actorType: 'user',
      actorId: authCtx.userId,
      action: 'auth.totp_enabled',
      resourceType: 'user',
      resourceId: authCtx.userId,
      metadata: {},
      ...info,
    });
    res.json({ enabled: true });
  });

  router.post('/totp/disable', auth, async (req: Request, res: Response) => {
    const authCtx = req.auth!;
    const body = totpCodeSchema.parse(req.body);
    await disableTotp(pool, runtime.totpKey, authCtx.userId, body.code);
    const info = clientInfo(req);
    await appendAudit(pool, {
      actorType: 'user',
      actorId: authCtx.userId,
      action: 'auth.totp_disabled',
      resourceType: 'user',
      resourceId: authCtx.userId,
      metadata: {},
      ...info,
    });
    res.json({ enabled: false });
  });

  return router;
}

export { enforceStepUp };
