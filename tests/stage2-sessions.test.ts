import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  DEFAULT_PASSWORD,
  cookieValue,
  createTestContext,
  extractCookie,
  loginUser,
  rawSetCookie,
  registerAndLogin,
  registerUser,
  uniqueEmail,
  type TestContext,
} from './helpers/context.js';
import { sha256Hex } from '../src/util/crypto.js';

describe('Stage 2 — sessions and refresh tokens', () => {
  let ctx: TestContext;

  beforeAll(async () => {
    // Generous concurrency window so the two-tab race test is deterministic in CI.
    ctx = await createTestContext({ refreshConcurrencyWindowMs: 1000 });
  });

  afterAll(async () => {
    await ctx.close();
  });

  it('sets an HttpOnly refresh cookie and stores only its hash', async () => {
    const email = uniqueEmail('cookie');
    await registerUser(ctx, email);
    const login = await ctx.request.post('/auth/login').send({ email, password: DEFAULT_PASSWORD });
    expect(login.status).toBe(200);

    const rawCookie = rawSetCookie(login, ctx.config.cookieName);
    expect(rawCookie).toBeDefined();
    expect(rawCookie).toContain('HttpOnly');
    expect(rawCookie).toContain('SameSite=Strict');
    expect(rawCookie).toContain('Path=/auth');
    expect(rawCookie).not.toContain('Secure');

    const token = cookieValue(login, ctx.config.cookieName)!;
    expect(token.length).toBeGreaterThanOrEqual(40);
    expect(login.body.refreshToken).toBeUndefined();

    const rows = await ctx.pool.query<{ token_hash: string; session_id: string }>(
      'SELECT token_hash, session_id FROM refresh_tokens WHERE session_id = $1',
      [login.body.sessionId],
    );
    expect(rows.rowCount).toBe(1);
    expect(rows.rows[0]!.token_hash).toBe(sha256Hex(token));
    expect(rows.rows[0]!.token_hash).not.toBe(token);

    const session = await ctx.pool.query<{ amr: string[]; auth_time: Date }>(
      'SELECT amr, auth_time FROM sessions WHERE id = $1',
      [login.body.sessionId],
    );
    expect(session.rows[0]!.amr).toEqual(['pwd']);
    expect(session.rows[0]!.auth_time).toBeInstanceOf(Date);
  });

  it('rotates refresh tokens inside a transaction and records login/refresh audits', async () => {
    const email = uniqueEmail('rotate');
    const login = await registerAndLogin(ctx, email);

    const refreshed = await ctx.request.post('/auth/refresh').set('Cookie', login.cookie);
    expect(refreshed.status).toBe(200);
    expect(refreshed.body.accessToken).toBeTruthy();
    const newToken = cookieValue(refreshed, ctx.config.cookieName)!;
    expect(newToken).toBeTruthy();
    const oldRaw = login.cookie.split('=')[1]!;
    expect(newToken).not.toBe(oldRaw);

    const rows = await ctx.pool.query<{
      id: string;
      token_hash: string;
      parent_id: string | null;
      replaced_by_id: string | null;
      used_at: Date | null;
    }>(
      'SELECT id, token_hash, parent_id, replaced_by_id, used_at FROM refresh_tokens WHERE session_id = $1 ORDER BY issued_at ASC',
      [login.sessionId],
    );
    expect(rows.rowCount).toBe(2);
    const [oldRow, newRow] = rows.rows;
    expect(oldRow!.token_hash).toBe(sha256Hex(oldRaw));
    expect(oldRow!.used_at).not.toBeNull();
    expect(oldRow!.replaced_by_id).toBe(newRow!.id);
    expect(newRow!.parent_id).toBe(oldRow!.id);
    expect(newRow!.token_hash).toBe(sha256Hex(newToken));
    expect(newRow!.used_at).toBeNull();

    // Both access tokens remain valid (access tokens are short-lived and not rotated).
    for (const token of [login.token, refreshed.body.accessToken as string]) {
      const sessions = await ctx.request.get('/auth/sessions').set('Authorization', `Bearer ${token}`);
      expect(sessions.status).toBe(200);
    }

    const audits = await ctx.pool.query<{ action: string }>(
      "SELECT action FROM audit_logs WHERE action IN ('auth.login', 'auth.refresh')",
    );
    const actions = audits.rows.map((r) => r.action);
    expect(actions).toContain('auth.login');
    expect(actions).toContain('auth.refresh');
  });

  it('handles two tabs refreshing at once: one wins, the other gets 409 without revoking the family', async () => {
    const email = uniqueEmail('race');
    const login = await registerAndLogin(ctx, email);

    const [a, b] = await Promise.all([
      ctx.request.post('/auth/refresh').set('Cookie', login.cookie),
      ctx.request.post('/auth/refresh').set('Cookie', login.cookie),
    ]);
    const statuses = [a.status, b.status].sort((x, y) => x - y);
    expect(statuses).toEqual([200, 409]);

    const winner = a.status === 200 ? a : b;
    const loser = a.status === 409 ? a : b;
    expect(loser.body.error).toBe('refresh_in_progress');
    expect(extractCookie(winner, ctx.config.cookieName)).toBeDefined();

    const session = await ctx.pool.query<{ revoked_at: Date | null; revoked_reason: string | null }>(
      'SELECT revoked_at, revoked_reason FROM sessions WHERE id = $1',
      [login.sessionId],
    );
    expect(session.rows[0]!.revoked_at).toBeNull();
    expect(session.rows[0]!.revoked_reason).toBeNull();

    // The winning tab's new cookie keeps the session alive.
    const nextCookie = extractCookie(winner, ctx.config.cookieName)!;
    const retry = await ctx.request.post('/auth/refresh').set('Cookie', nextCookie);
    expect(retry.status).toBe(200);
  });

  it('revokes the whole token family when an already-used refresh token is replayed', async () => {
    const email = uniqueEmail('reuse');
    const login = await registerAndLogin(ctx, email);

    const first = await ctx.request.post('/auth/refresh').set('Cookie', login.cookie);
    expect(first.status).toBe(200);
    const r2 = extractCookie(first, ctx.config.cookieName)!;

    const second = await ctx.request.post('/auth/refresh').set('Cookie', r2);
    expect(second.status).toBe(200);
    const r3 = extractCookie(second, ctx.config.cookieName)!;
    const newestAccess = second.body.accessToken as string;

    // Replay an old token from the same family: the whole family must be revoked.
    const replay = await ctx.request.post('/auth/refresh').set('Cookie', login.cookie);
    expect(replay.status).toBe(401);
    expect(replay.body.error).toBe('refresh_token_reuse');
    expect(rawSetCookie(replay, ctx.config.cookieName)).toContain('Expires=Thu, 01 Jan 1970');

    const session = await ctx.pool.query<{ revoked_at: Date | null; revoked_reason: string | null }>(
      'SELECT revoked_at, revoked_reason FROM sessions WHERE id = $1',
      [login.sessionId],
    );
    expect(session.rows[0]!.revoked_at).not.toBeNull();
    expect(session.rows[0]!.revoked_reason).toBe('refresh_token_reuse');

    const tokens = await ctx.pool.query<{ active: string }>(
      `SELECT count(*)::text AS active FROM refresh_tokens
       WHERE session_id = $1 AND used_at IS NULL AND revoked_at IS NULL`,
      [login.sessionId],
    );
    expect(tokens.rows[0]!.active).toBe('0');

    // Even the newest token can no longer refresh, and its access token is blocklisted.
    const afterRevoke = await ctx.request.post('/auth/refresh').set('Cookie', r3);
    expect(afterRevoke.status).toBe(401);
    expect(afterRevoke.body.error).toBe('invalid_refresh_token');

    const blockedAccess = await ctx.request
      .get('/auth/sessions')
      .set('Authorization', `Bearer ${newestAccess}`);
    expect(blockedAccess.status).toBe(401);
    expect(blockedAccess.body.error).toBe('token_revoked');

    const alert = await ctx.pool.query<{ metadata: Record<string, unknown> }>(
      "SELECT metadata FROM audit_logs WHERE action = 'auth.refresh_reuse_detected' ORDER BY seq DESC LIMIT 1",
    );
    expect(alert.rows[0]!.metadata).toMatchObject({ severity: 'high', sessionId: login.sessionId });
  });

  it('lists sessions, revokes only the caller’s sessions and blocks revoked access tokens', async () => {
    const email = uniqueEmail('sessions');
    await registerUser(ctx, email);
    const first = await loginUser(ctx, email);
    const second = await loginUser(ctx, email);

    const list = await ctx.request
      .get('/auth/sessions')
      .set('Authorization', `Bearer ${first.token}`);
    expect(list.status).toBe(200);
    expect(list.body.sessions).toHaveLength(2);
    const current = (list.body.sessions as Array<{ id: string; current: boolean }>).find(
      (s) => s.current,
    );
    expect(current?.id).toBe(first.sessionId);

    // Another user cannot revoke someone else's session (and the attempt rolls back).
    const stranger = await registerAndLogin(ctx);
    const foreign = await ctx.request
      .delete(`/auth/sessions/${first.sessionId}`)
      .set('Authorization', `Bearer ${stranger.token}`);
    expect(foreign.status).toBe(404);
    const stillValid = await ctx.request
      .get('/auth/sessions')
      .set('Authorization', `Bearer ${first.token}`);
    expect(stillValid.status).toBe(200);

    const revoke = await ctx.request
      .delete(`/auth/sessions/${second.sessionId}`)
      .set('Authorization', `Bearer ${first.token}`);
    expect(revoke.status).toBe(200);
    expect(revoke.body.revoked).toBe(true);

    const revokedSession = await ctx.pool.query<{ revoked_reason: string }>(
      'SELECT revoked_reason FROM sessions WHERE id = $1',
      [second.sessionId],
    );
    expect(revokedSession.rows[0]!.revoked_reason).toBe('user_revoked');

    const blockedAccess = await ctx.request
      .get('/auth/sessions')
      .set('Authorization', `Bearer ${second.token}`);
    expect(blockedAccess.status).toBe(401);
    expect(blockedAccess.body.error).toBe('token_revoked');

    const blockedRefresh = await ctx.request.post('/auth/refresh').set('Cookie', second.cookie);
    expect(blockedRefresh.status).toBe(401);
    expect(blockedRefresh.body.error).toBe('invalid_refresh_token');

    // The current session is unaffected.
    const firstStillOk = await ctx.request
      .get('/auth/sessions')
      .set('Authorization', `Bearer ${first.token}`);
    expect(firstStillOk.status).toBe(200);

    const revokeAudits = await ctx.pool.query(
      "SELECT 1 FROM audit_logs WHERE action = 'session.revoked' AND resource_id = $1",
      [second.sessionId],
    );
    expect(revokeAudits.rowCount).toBeGreaterThan(0);
  });

  it('logout revokes the session, clears the cookie and rejects expired refresh tokens', async () => {
    const email = uniqueEmail('logout');
    const login = await registerAndLogin(ctx, email);

    const logout = await ctx.request
      .post('/auth/logout')
      .set('Authorization', `Bearer ${login.token}`);
    expect(logout.status).toBe(200);
    expect(rawSetCookie(logout, ctx.config.cookieName)).toContain('Expires=Thu, 01 Jan 1970');

    const refresh = await ctx.request.post('/auth/refresh').set('Cookie', login.cookie);
    expect(refresh.status).toBe(401);
    const access = await ctx.request.get('/auth/sessions').set('Authorization', `Bearer ${login.token}`);
    expect(access.status).toBe(401);
    expect(access.body.error).toBe('token_revoked');

    // Expired refresh token is rejected.
    const email2 = uniqueEmail('expired');
    const login2 = await registerAndLogin(ctx, email2);
    await ctx.pool.query(
      "UPDATE refresh_tokens SET expires_at = now() - interval '1 second' WHERE session_id = $1",
      [login2.sessionId],
    );
    const expired = await ctx.request.post('/auth/refresh').set('Cookie', login2.cookie);
    expect(expired.status).toBe(401);
    expect(expired.body.error).toBe('invalid_refresh_token');
  });
});
