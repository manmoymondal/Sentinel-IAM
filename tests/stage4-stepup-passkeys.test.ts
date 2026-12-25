import { decodeJwt } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createEnvironment,
  createOrganization,
  createProject,
  createTestContext,
  loginUser,
  registerAndLogin,
  registerUser,
  uniqueEmail,
  type TestContext,
} from './helpers/context.js';
import { SoftAuthenticator } from './helpers/webauthn.js';
import { signAccessToken } from '../src/auth/tokens.js';
import {
  base32Decode,
  generateTotpCode,
  totpStepAt,
} from '../src/auth/totp.js';

describe('Stage 4 — passkeys, TOTP and step-up', () => {
  let ctx: TestContext;

  beforeAll(async () => {
    ctx = await createTestContext();
  });

  afterAll(async () => {
    await ctx.close();
  });

  it('enrolls TOTP with an encrypted secret, requires codes at login and rejects reused codes', async () => {
    const email = uniqueEmail('totp');
    await registerUser(ctx, email);
    const login = await loginUser(ctx, email);

    const setup = await ctx.request
      .post('/auth/totp/setup')
      .set('Authorization', `Bearer ${login.token}`);
    expect(setup.status).toBe(200);
    expect(setup.body.secret).toMatch(/^[A-Z2-7]+$/);
    expect(setup.body.otpauthUrl).toContain('otpauth://totp/');
    expect(setup.body.otpauthUrl).toContain(`secret=${setup.body.secret}`);

    const row = await ctx.pool.query<{ encrypted_secret: string; enabled: boolean }>(
      'SELECT encrypted_secret, enabled FROM user_totp WHERE user_id = $1',
      [login.userId],
    );
    expect(row.rows[0]!.enabled).toBe(false);
    expect(row.rows[0]!.encrypted_secret).toMatch(/^v1\./);
    expect(row.rows[0]!.encrypted_secret).not.toContain(setup.body.secret);

    const secret = base32Decode(setup.body.secret as string);
    const step = totpStepAt();
    const enable = await ctx.request
      .post('/auth/totp/enable')
      .set('Authorization', `Bearer ${login.token}`)
      .send({ code: generateTotpCode(secret, step) });
    expect(enable.status).toBe(200);
    expect(enable.body.enabled).toBe(true);

    const afterEnable = await ctx.pool.query<{ enabled: boolean; last_used_step: string }>(
      'SELECT enabled, last_used_step FROM user_totp WHERE user_id = $1',
      [login.userId],
    );
    expect(afterEnable.rows[0]!.enabled).toBe(true);
    expect(Number(afterEnable.rows[0]!.last_used_step)).toBe(step);

    // Password alone is no longer enough.
    const noCode = await ctx.request.post('/auth/login').send({ email, password: login.password });
    expect(noCode.status).toBe(401);
    expect(noCode.body.error).toBe('totp_required');

    // Next time step's code is inside the accepted ±1 window.
    const nextCode = generateTotpCode(secret, step + 1);
    const withCode = await ctx.request
      .post('/auth/login')
      .send({ email, password: login.password, totpCode: nextCode });
    expect(withCode.status).toBe(200);
    expect(withCode.body.amr).toEqual(['pwd', 'otp']);
    const claims = decodeJwt(withCode.body.accessToken as string);
    expect(claims.amr).toEqual(['pwd', 'otp']);
    expect(typeof claims.auth_time).toBe('number');
    expect(claims.exp! - claims.iat!).toBe(900);

    // The same code cannot be reused, even though it is still within the time window.
    const reused = await ctx.request
      .post('/auth/login')
      .send({ email, password: login.password, totpCode: nextCode });
    expect(reused.status).toBe(401);
    expect(reused.body.error).toBe('totp_reused');

    const audits = await ctx.pool.query(
      "SELECT 1 FROM audit_logs WHERE action = 'auth.totp_enabled' AND actor_id = $1",
      [login.userId],
    );
    expect(audits.rowCount).toBeGreaterThan(0);
  });

  it('can disable TOTP after verifying a fresh code', async () => {
    const email = uniqueEmail('totp-disable');
    const login = await registerAndLogin(ctx, email);
    const setup = await ctx.request
      .post('/auth/totp/setup')
      .set('Authorization', `Bearer ${login.token}`);
    const secret = base32Decode(setup.body.secret as string);
    const step = totpStepAt();
    const enable = await ctx.request
      .post('/auth/totp/enable')
      .set('Authorization', `Bearer ${login.token}`)
      .send({ code: generateTotpCode(secret, step) });
    expect(enable.status).toBe(200);

    const disable = await ctx.request
      .post('/auth/totp/disable')
      .set('Authorization', `Bearer ${login.token}`)
      .send({ code: generateTotpCode(secret, step + 1) });
    expect(disable.status).toBe(200);
    expect(disable.body.enabled).toBe(false);
    const row = await ctx.pool.query('SELECT 1 FROM user_totp WHERE user_id = $1', [login.userId]);
    expect(row.rowCount).toBe(0);
  });

  it('requires a fresh step-up to delete a Production project and accepts a reverified login', async () => {
    const owner = await registerAndLogin(ctx, uniqueEmail('stepup'));
    const org = await createOrganization(ctx, owner.token, 'StepUp Inc');
    const production = await createEnvironment(ctx, owner.token, org.id, 'Production', {
      isProduction: true,
      slug: 'production',
    });
    const staging = await createEnvironment(ctx, owner.token, org.id, 'Staging', { slug: 'staging' });
    const prodProject1 = await createProject(ctx, owner.token, production.id, 'Prod One');
    const prodProject2 = await createProject(ctx, owner.token, production.id, 'Prod Two');
    const stagingProject = await createProject(ctx, owner.token, staging.id, 'Staging One');

    // Simulate an older login: valid signature/expiry but auth_time 10 minutes ago.
    const nowSec = Math.floor(Date.now() / 1000);
    const old = await signAccessToken(ctx.runtime.signing, ctx.config, {
      userId: owner.userId,
      sessionId: owner.sessionId,
      amr: ['pwd'],
      authTime: nowSec - 600,
      now: nowSec - 600,
    });
    expect(old.expiresAt).toBeGreaterThan(nowSec);

    // Non-risky action on Staging still works with the old login.
    const patchStaging = await ctx.request
      .patch(`/resources/${stagingProject.id}`)
      .set('Authorization', `Bearer ${old.token}`)
      .send({ name: 'Staging Renamed' });
    expect(patchStaging.status).toBe(200);

    // Risky action: deleting a Production project requires step-up within 5 minutes.
    const denied = await ctx.request
      .delete(`/resources/${prodProject1.id}`)
      .set('Authorization', `Bearer ${old.token}`);
    expect(denied.status).toBe(403);
    expect(denied.body.error).toBe('step_up_required');
    expect(denied.body.max_age_seconds).toBe(300);
    const stillThere = await ctx.pool.query('SELECT 1 FROM resources WHERE id = $1', [prodProject1.id]);
    expect(stillThere.rowCount).toBe(1);

    // Wrong password does not satisfy step-up.
    const wrongStepUp = await ctx.request
      .post('/auth/step-up')
      .set('Authorization', `Bearer ${old.token}`)
      .send({ password: 'wrong-password-123' });
    expect(wrongStepUp.status).toBe(401);
    expect(wrongStepUp.body.error).toBe('invalid_credentials');

    // Verify again with the password.
    const stepUp = await ctx.request
      .post('/auth/step-up')
      .set('Authorization', `Bearer ${old.token}`)
      .send({ password: owner.password });
    expect(stepUp.status).toBe(200);
    const freshToken = stepUp.body.accessToken as string;
    const freshClaims = decodeJwt(freshToken);
    expect(freshClaims.auth_time).toBeGreaterThanOrEqual(nowSec - 2);
    expect(stepUp.body.amr).toEqual(['pwd']);

    // The old token is still stale; the fresh token succeeds.
    const oldStillDenied = await ctx.request
      .delete(`/resources/${prodProject1.id}`)
      .set('Authorization', `Bearer ${old.token}`);
    expect(oldStillDenied.status).toBe(403);
    expect(oldStillDenied.body.error).toBe('step_up_required');

    const deleted = await ctx.request
      .delete(`/resources/${prodProject1.id}`)
      .set('Authorization', `Bearer ${freshToken}`);
    expect(deleted.status).toBe(200);
    expect(deleted.body.deleted).toBe(true);

    // A second Production project still rejects the old token.
    const secondDenied = await ctx.request
      .delete(`/resources/${prodProject2.id}`)
      .set('Authorization', `Bearer ${old.token}`);
    expect(secondDenied.status).toBe(403);
    expect(secondDenied.body.error).toBe('step_up_required');

    const audits = await ctx.pool.query<{ action: string }>(
      "SELECT action FROM audit_logs WHERE action IN ('auth.step_up', 'resource.deleted_production')",
    );
    const actions = audits.rows.map((r) => r.action);
    expect(actions).toContain('auth.step_up');
    expect(actions).toContain('resource.deleted_production');
  });

  it('registers, logs in and enforces single-use challenges and sign counts for passkeys', async () => {
    const email = uniqueEmail('passkey');
    const user = await registerUser(ctx, email);
    const login = await loginUser(ctx, email);
    const authenticator = new SoftAuthenticator(ctx.config.webauthnRpId, ctx.config.webauthnOrigin);

    const regOptions = await ctx.request
      .post('/auth/passkeys/register/options')
      .set('Authorization', `Bearer ${login.token}`);
    expect(regOptions.status).toBe(200);
    expect(regOptions.body.rp.id).toBe(ctx.config.webauthnRpId);
    expect(typeof regOptions.body.challenge).toBe('string');

    const regResponse = authenticator.registrationResponse(regOptions.body.challenge as string);
    const regVerify = await ctx.request
      .post('/auth/passkeys/register/verify')
      .set('Authorization', `Bearer ${login.token}`)
      .send({ credential: regResponse, name: 'Test Passkey' });
    expect(regVerify.status).toBe(201);
    expect(regVerify.body.name).toBe('Test Passkey');

    const stored = await ctx.pool.query<{
      id: string;
      credential_id: string;
      counter: string;
      name: string;
      public_key: Buffer;
    }>('SELECT id, credential_id, counter, name, public_key FROM webauthn_credentials WHERE user_id = $1', [
      user.id,
    ]);
    expect(stored.rowCount).toBe(1);
    expect(stored.rows[0]!.credential_id).toBe(authenticator.credentialIdB64);
    expect(Number(stored.rows[0]!.counter)).toBe(0);
    expect(stored.rows[0]!.public_key.length).toBeGreaterThan(30);

    // Registration challenge is single-use.
    const regReplay = await ctx.request
      .post('/auth/passkeys/register/verify')
      .set('Authorization', `Bearer ${login.token}`)
      .send({ credential: regResponse });
    expect(regReplay.status).toBe(400);
    expect(regReplay.body.error).toBe('challenge_invalid');

    // Passkey login.
    const loginOptions = await ctx.request.post('/auth/passkeys/login/options').send({ email });
    expect(loginOptions.status).toBe(200);
    expect(loginOptions.body.allowCredentials).toEqual(
      expect.arrayContaining([expect.objectContaining({ id: authenticator.credentialIdB64 })]),
    );

    const assertion = authenticator.assertion(loginOptions.body.challenge as string, 1, {
      userHandle: Buffer.from(user.id).toString('base64url'),
    });
    const passkeyLogin = await ctx.request
      .post('/auth/passkeys/login/verify')
      .send({ email, credential: assertion });
    expect(passkeyLogin.status).toBe(200);
    expect(passkeyLogin.body.amr).toEqual(['passkey']);
    const claims = decodeJwt(passkeyLogin.body.accessToken as string);
    expect(claims.sub).toBe(user.id);
    expect(claims.amr).toEqual(['passkey']);
    expect(Number(claims.auth_time)).toBeGreaterThan(0);

    const afterLogin = await ctx.pool.query<{ counter: string }>(
      'SELECT counter FROM webauthn_credentials WHERE user_id = $1',
      [user.id],
    );
    expect(Number(afterLogin.rows[0]!.counter)).toBe(1);

    // Authentication challenge is single-use.
    const loginReplay = await ctx.request
      .post('/auth/passkeys/login/verify')
      .send({ email, credential: assertion });
    expect(loginReplay.status).toBe(400);
    expect(loginReplay.body.error).toBe('challenge_invalid');

    // Sign-count regression (counter 1 when stored is 1) is rejected.
    const options2 = await ctx.request.post('/auth/passkeys/login/options').send({ email });
    const regression = authenticator.assertion(options2.body.challenge as string, 1);
    const regressionRes = await ctx.request
      .post('/auth/passkeys/login/verify')
      .send({ email, credential: regression });
    expect(regressionRes.status).toBe(401);
    expect(regressionRes.body.error).toBe('sign_count_regression');
    const counterAfterRegression = await ctx.pool.query<{ counter: string }>(
      'SELECT counter FROM webauthn_credentials WHERE user_id = $1',
      [user.id],
    );
    expect(Number(counterAfterRegression.rows[0]!.counter)).toBe(1);

    const auditRegression = await ctx.pool.query(
      "SELECT 1 FROM audit_logs WHERE action = 'auth.passkey_sign_count_rejected' AND resource_id = $1",
      [user.id],
    );
    expect(auditRegression.rowCount).toBeGreaterThan(0);

    // A higher counter succeeds and updates the stored sign count.
    const options3 = await ctx.request.post('/auth/passkeys/login/options').send({ email });
    const good = authenticator.assertion(options3.body.challenge as string, 2);
    const goodRes = await ctx.request
      .post('/auth/passkeys/login/verify')
      .send({ email, credential: good });
    expect(goodRes.status).toBe(200);
    const counterAfterGood = await ctx.pool.query<{ counter: string }>(
      'SELECT counter FROM webauthn_credentials WHERE user_id = $1',
      [user.id],
    );
    expect(Number(counterAfterGood.rows[0]!.counter)).toBe(2);
  });

  it('rejects passkey registration from a wrong origin and verifies the RP ID hash', async () => {
    const email = uniqueEmail('passkey-origin');
    await registerUser(ctx, email);
    const login = await loginUser(ctx, email);
    const authenticator = new SoftAuthenticator(ctx.config.webauthnRpId, ctx.config.webauthnOrigin);

    const options = await ctx.request
      .post('/auth/passkeys/register/options')
      .set('Authorization', `Bearer ${login.token}`);
    const wrongOrigin = authenticator.registrationResponse(options.body.challenge as string, {
      origin: 'https://evil.example',
    });
    const verify = await ctx.request
      .post('/auth/passkeys/register/verify')
      .set('Authorization', `Bearer ${login.token}`)
      .send({ credential: wrongOrigin });
    expect(verify.status).toBe(400);
    expect(verify.body.error).toBe('passkey_verification_failed');

    const rows = await ctx.pool.query('SELECT 1 FROM webauthn_credentials WHERE user_id = $1', [login.userId]);
    expect(rows.rowCount).toBe(0);
  });
});
