import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createLocalJWKSet, jwtVerify } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  DEFAULT_PASSWORD,
  createTestContext,
  loginUser,
  registerUser,
  uniqueEmail,
  type TestContext,
} from './helpers/context.js';
import { signAccessToken } from '../src/auth/tokens.js';

const execFileAsync = promisify(execFile);

describe('Stage 1 — foundation and signed tokens', () => {
  let ctx: TestContext;

  beforeAll(async () => {
    ctx = await createTestContext({ loginMaxFailures: 3, loginFailureWindowSec: 60 });
  });

  afterAll(async () => {
    await ctx.close();
  });

  it('reports PostgreSQL and Redis health', async () => {
    const res = await ctx.request.get('/health');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: 'ok', postgres: 'ok', redis: 'ok' });
  });

  it('registers with validation and stores an Argon2id password hash', async () => {
    const badEmail = await ctx.request
      .post('/auth/register')
      .send({ email: 'not-an-email', password: DEFAULT_PASSWORD });
    expect(badEmail.status).toBe(400);
    expect(badEmail.body.error).toBe('validation_error');

    const shortPassword = await ctx.request
      .post('/auth/register')
      .send({ email: uniqueEmail(), password: 'short' });
    expect(shortPassword.status).toBe(400);

    const email = uniqueEmail('argon');
    const res = await ctx.request
      .post('/auth/register')
      .send({ email, password: DEFAULT_PASSWORD, displayName: 'Argon User' });
    expect(res.status).toBe(201);
    expect(res.body.user).toMatchObject({ email, displayName: 'Argon User' });
    expect(res.body.user.id).toMatch(/^[0-9a-f-]{36}$/);
    expect(res.body.user.password).toBeUndefined();
    expect(res.body.user.passwordHash).toBeUndefined();

    const row = await ctx.pool.query<{ password_hash: string }>(
      'SELECT password_hash FROM users WHERE id = $1',
      [res.body.user.id],
    );
    expect(row.rows[0]!.password_hash).toMatch(/^\$argon2id\$/);
    expect(row.rows[0]!.password_hash).not.toContain(DEFAULT_PASSWORD);

    const duplicate = await ctx.request
      .post('/auth/register')
      .send({ email: email.toUpperCase(), password: DEFAULT_PASSWORD });
    expect(duplicate.status).toBe(409);
    expect(duplicate.body.error).toBe('email_taken');
  });

  it('publishes a public JWKS and issues 15-minute ES256 access tokens', async () => {
    const email = uniqueEmail('jwt');
    const user = await registerUser(ctx, email);
    const login = await ctx.request.post('/auth/login').send({ email, password: DEFAULT_PASSWORD });
    expect(login.status).toBe(200);
    const token = login.body.accessToken as string;
    expect(login.body.tokenType).toBe('Bearer');
    expect(login.body.expiresIn).toBe(900);
    expect(login.body.amr).toEqual(['pwd']);

    const jwksRes = await ctx.request.get('/.well-known/jwks.json');
    expect(jwksRes.status).toBe(200);
    expect(jwksRes.body.keys).toHaveLength(1);
    const jwk = jwksRes.body.keys[0];
    expect(jwk).toMatchObject({ kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig' });
    expect(typeof jwk.kid).toBe('string');
    expect(jwk.d).toBeUndefined();
    expect(jwk.privateKey).toBeUndefined();

    const jwks = createLocalJWKSet(jwksRes.body);
    const { payload, protectedHeader } = await jwtVerify(token, jwks, {
      issuer: ctx.config.issuer,
      audience: ctx.config.apiAudience,
      algorithms: ['ES256'],
    });
    expect(protectedHeader.alg).toBe('ES256');
    expect(protectedHeader.kid).toBe(jwk.kid);
    expect(payload.sub).toBe(user.id);
    expect(payload.iss).toBe(ctx.config.issuer);
    expect(payload.aud).toBe(ctx.config.apiAudience);
    expect(payload.amr).toEqual(['pwd']);
    expect(typeof payload.auth_time).toBe('number');
    expect(typeof payload.sid).toBe('string');
    expect(payload.exp! - payload.iat!).toBe(900);

    // The access token is accepted by an authenticated endpoint.
    const sessions = await ctx.request.get('/auth/sessions').set('Authorization', `Bearer ${token}`);
    expect(sessions.status).toBe(200);
  });

  it('verifies a token with the standalone script using only the public JWKS', async () => {
    const email = uniqueEmail('script');
    await registerUser(ctx, email);
    const login = await loginUser(ctx, email);

    const server = ctx.app.listen(0);
    try {
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('no address');
      const jwksUrl = `http://127.0.0.1:${address.port}/.well-known/jwks.json`;
      const { stdout } = await execFileAsync(process.execPath, [
        'scripts/verify-token.mjs',
        login.token,
        jwksUrl,
      ]);
      const parsed = JSON.parse(stdout) as { valid: boolean; claims: { sub: string; amr: string[] } };
      expect(parsed.valid).toBe(true);
      expect(parsed.claims.sub).toBe(login.userId);
      expect(parsed.claims.amr).toEqual(['pwd']);

      const tampered = `${login.token.slice(0, -2)}${login.token.endsWith('AA') ? 'BB' : 'AA'}`;
      await expect(
        execFileAsync(process.execPath, ['scripts/verify-token.mjs', tampered, jwksUrl]),
      ).rejects.toThrow();
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('rejects expired, altered and wrong-key tokens', async () => {
    const email = uniqueEmail('bad-tokens');
    await registerUser(ctx, email);
    const login = await loginUser(ctx, email);

    // Altered signature
    const parts = login.token.split('.');
    const signature = parts[2]!;
    const altered = `${parts[0]}.${parts[1]}.${signature.slice(0, -4)}AAAA`;
    const alteredRes = await ctx.request.get('/auth/sessions').set('Authorization', `Bearer ${altered}`);
    expect(alteredRes.status).toBe(401);
    expect(alteredRes.body.error).toBe('invalid_token');

    // Wrong key signature: structurally valid JWT signed by attacker key.
    const { generateKeyPairSync } = await import('node:crypto');
    const attacker = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const nowSec = Math.floor(Date.now() / 1000);
    const { SignJWT } = await import('jose');
    const forged = await new SignJWT({ sid: login.sessionId, amr: ['pwd'], auth_time: nowSec, jti: 'x' })
      .setProtectedHeader({ alg: 'ES256', kid: 'attacker', typ: 'JWT' })
      .setIssuer(ctx.config.issuer)
      .setAudience(ctx.config.apiAudience)
      .setSubject(login.userId)
      .setIssuedAt(nowSec)
      .setExpirationTime(nowSec + 900)
      .sign(attacker.privateKey);
    const forgedRes = await ctx.request.get('/auth/sessions').set('Authorization', `Bearer ${forged}`);
    expect(forgedRes.status).toBe(401);

    // Expired token signed with the real key but issued 16 minutes ago.
    const expiredAt = nowSec - 16 * 60;
    const expired = await signAccessToken(ctx.runtime.signing, ctx.config, {
      userId: login.userId,
      sessionId: login.sessionId,
      amr: ['pwd'],
      authTime: expiredAt,
      now: expiredAt,
    });
    const expiredRes = await ctx.request
      .get('/auth/sessions')
      .set('Authorization', `Bearer ${expired.token}`);
    expect(expiredRes.status).toBe(401);
    expect(expiredRes.body.error).toBe('invalid_token');
  });

  it('rate limits failed logins through Redis and clears the counter on success', async () => {
    const email = uniqueEmail('limit');
    await registerUser(ctx, email);

    for (let i = 0; i < 3; i += 1) {
      const res = await ctx.request
        .post('/auth/login')
        .send({ email, password: 'wrong-password-123' });
      expect(res.status).toBe(401);
      expect(res.body.error).toBe('invalid_credentials');
    }

    const blocked = await ctx.request.post('/auth/login').send({ email, password: DEFAULT_PASSWORD });
    expect(blocked.status).toBe(429);
    expect(blocked.body.error).toBe('too_many_attempts');
    expect(Number(blocked.headers['retry-after'])).toBeGreaterThan(0);

    const ttl = await ctx.redis.ttl(`auth:login:fail:${email}`);
    expect(ttl).toBeGreaterThan(0);

    // Clearing the failure window (e.g. after it expires) allows a fresh login.
    await ctx.redis.del(`auth:login:fail:${email}`);
    const ok = await ctx.request.post('/auth/login').send({ email, password: DEFAULT_PASSWORD });
    expect(ok.status).toBe(200);
    expect(ok.body.accessToken).toBeTruthy();
  });
});
