import http from 'node:http';
import { createLocalJWKSet, SignJWT } from 'jose';
import supertest from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createOrganization,
  createTestContext,
  registerAndLogin,
  uniqueEmail,
  type LoggedInUser,
  type TestContext,
} from './helpers/context.js';
import { createBillingApp, type BillingAppOptions } from '../src/billing/app.js';
import { sha256Hex } from '../src/util/crypto.js';
import { signGatewayIdentity } from '../src/auth/tokens.js';

describe('Stage 5 — API keys and gateway', () => {
  let ctx: TestContext;
  let billingServer: http.Server;
  let billingApp: ReturnType<typeof createBillingApp>;
  let owner: LoggedInUser;
  let orgId: string;
  let mainKey: string;
  let mainKeyId: string;
  let readOnlyKey: string;
  let writeOnlyKey: string;
  let jwks: ReturnType<typeof createLocalJWKSet>;

  async function createKey(
    scopes: string[],
    extra: Record<string, unknown> = {},
    token = owner.token,
  ): Promise<{ id: string; key: string; keyPrefix: string }> {
    const res = await ctx.request
      .post(`/organizations/${orgId}/api-keys`)
      .set('Authorization', `Bearer ${token}`)
      .send({ name: 'Test Key', scopes, ...extra });
    expect(res.status).toBe(201);
    return { id: res.body.apiKey.id as string, key: res.body.key as string, keyPrefix: res.body.apiKey.keyPrefix as string };
  }

  beforeAll(async () => {
    ctx = await createTestContext({ gatewayRateLimitMax: 5, gatewayRateLimitWindowMs: 60_000 });
    const publicJwk = { ...ctx.runtime.signing.publicJwk, kid: ctx.runtime.signing.kid, alg: 'ES256', use: 'sig' };
    jwks = createLocalJWKSet({ keys: [publicJwk] });
    billingApp = createBillingApp({ jwks, issuer: ctx.config.issuer, audience: 'billing' });
    billingServer = http.createServer(billingApp);
    await new Promise<void>((resolve) => billingServer.listen(0, '127.0.0.1', resolve));
    const address = billingServer.address();
    if (!address || typeof address === 'string') throw new Error('billing server did not bind');
    const billingUrl = `http://127.0.0.1:${address.port}`;
    await ctx.pool.query("UPDATE gateway_services SET base_url = $1 WHERE slug = 'billing'", [billingUrl]);

    owner = await registerAndLogin(ctx, uniqueEmail('gateway-owner'));
    const org = await createOrganization(ctx, owner.token, 'Gateway Org');
    orgId = org.id;

    const main = await createKey(['billing:read', 'billing:write'], { name: 'Main Key' });
    mainKey = main.key;
    mainKeyId = main.id;
    readOnlyKey = (await createKey(['billing:read'], { name: 'Read Only' })).key;
    writeOnlyKey = (await createKey(['billing:write'], { name: 'Write Only' })).key;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => billingServer.close(() => resolve()));
    await ctx.close();
  });

  it('stores only the API key hash and first 6 random characters, and shows the key once', async () => {
    expect(mainKey).toMatch(/^sk_[A-Za-z0-9_-]{40}$/);
    const prefix = mainKey.slice(3, 9);
    expect(prefix).toMatch(/^[A-Za-z0-9_-]{6}$/);

    const rows = await ctx.pool.query<{
      key_prefix: string;
      key_hash: string;
      scopes: string[];
    }>('SELECT key_prefix, key_hash, scopes FROM api_keys WHERE id = $1', [mainKeyId]);
    expect(rows.rows[0]!.key_prefix).toBe(prefix);
    expect(rows.rows[0]!.key_hash).toBe(sha256Hex(mainKey));
    expect(rows.rows[0]!.key_hash).not.toContain(mainKey);
    expect(rows.rows[0]!.scopes).toEqual(['billing:read', 'billing:write']);

    const list = await ctx.request
      .get(`/organizations/${orgId}/api-keys`)
      .set('Authorization', `Bearer ${owner.token}`);
    expect(list.status).toBe(200);
    const serialized = JSON.stringify(list.body);
    expect(serialized).not.toContain(mainKey);
    expect(serialized).not.toContain(sha256Hex(mainKey));
    const listedKey = (list.body.apiKeys as Array<{ id: string }>).find((key) => key.id === mainKeyId);
    expect(listedKey).toMatchObject({ keyPrefix: prefix });
    expect((listedKey as Record<string, unknown>).key).toBeUndefined();
    expect((listedKey as Record<string, unknown>).keyHash).toBeUndefined();
  });

  it('proxies valid requests to Billing with a short-lived signed identity', async () => {
    const list = await ctx.request
      .get('/gateway/billing/charges')
      .set('Authorization', `Bearer ${mainKey}`);
    expect(list.status).toBe(200);
    expect(list.body.charges).toEqual([]);
    expect(list.body.identity).toMatchObject({ orgId, keyId: mainKeyId, scopes: ['billing:read', 'billing:write'] });

    const created = await ctx.request
      .post('/gateway/billing/charges')
      .set('Authorization', `Bearer ${mainKey}`)
      .send({ amount: 42.5, currency: 'usd', description: 'Pro plan' });
    expect(created.status).toBe(201);
    expect(created.body.charge).toMatchObject({
      orgId,
      amount: 42.5,
      currency: 'USD',
      description: 'Pro plan',
    });
    expect(created.body.identity.orgId).toBe(orgId);

    const after = await ctx.request
      .get('/gateway/billing/charges')
      .set('Authorization', `Bearer ${mainKey}`);
    expect(after.status).toBe(200);
    expect(after.body.charges).toHaveLength(1);

    // X-API-Key also works.
    const viaHeader = await ctx.request
      .get('/gateway/billing/charges')
      .set('X-API-Key', readOnlyKey);
    expect(viaHeader.status).toBe(200);
  });

  it('strips client X-Sentinel-* headers and replaces them with the gateway’s own signed identity', async () => {
    const res = await ctx.request
      .get('/gateway/billing/charges')
      .set('Authorization', `Bearer ${mainKey}`)
      .set('X-Sentinel-Identity', 'forged-token')
      .set('X-Sentinel-Org-Id', 'attacker-org')
      .set('X-Sentinel-User-Id', 'attacker-user')
      .set('X-Sentinel-Scopes', 'billing:write admin');
    expect(res.status).toBe(200);
    expect(res.body.identity.orgId).toBe(orgId);
    expect(res.body.identity.keyId).toBe(mainKeyId);

    // Fake headers alone are not credentials.
    const fakeOnly = await ctx.request
      .get('/gateway/billing/charges')
      .set('X-Sentinel-Identity', 'forged-token')
      .set('X-Sentinel-Org-Id', 'attacker-org');
    expect(fakeOnly.status).toBe(401);
    expect(fakeOnly.body.error).toBe('missing_api_key');
  });

  it('rejects keys with the wrong scope', async () => {
    const deniedWrite = await ctx.request
      .post('/gateway/billing/charges')
      .set('Authorization', `Bearer ${readOnlyKey}`)
      .send({ amount: 10 });
    expect(deniedWrite.status).toBe(403);
    expect(deniedWrite.body.error).toBe('insufficient_scope');

    const allowedRead = await ctx.request
      .get('/gateway/billing/charges')
      .set('Authorization', `Bearer ${readOnlyKey}`);
    expect(allowedRead.status).toBe(200);

    const deniedRead = await ctx.request
      .get('/gateway/billing/charges')
      .set('Authorization', `Bearer ${writeOnlyKey}`);
    expect(deniedRead.status).toBe(403);
    expect(deniedRead.body.error).toBe('insufficient_scope');
  });

  it('rejects unknown services, unsafe paths, revoked keys, expired keys and bad keys', async () => {
    const unknown = await ctx.request
      .get('/gateway/unknown/charges')
      .set('Authorization', `Bearer ${mainKey}`);
    expect(unknown.status).toBe(404);
    expect(unknown.body.error).toBe('service_not_found');

    const traversal = await ctx.request
      .get('/gateway/billing/%2e%2e%2fsecret')
      .set('Authorization', `Bearer ${mainKey}`);
    expect(traversal.status).toBe(400);
    expect(traversal.body.error).toBe('invalid_path');

    const revoked = await createKey(['billing:read'], { name: 'To Revoke' });
    const revoke = await ctx.request
      .delete(`/organizations/${orgId}/api-keys/${revoked.id}`)
      .set('Authorization', `Bearer ${owner.token}`);
    expect(revoke.status).toBe(200);
    const revokedUse = await ctx.request
      .get('/gateway/billing/charges')
      .set('Authorization', `Bearer ${revoked.key}`);
    expect(revokedUse.status).toBe(401);
    expect(revokedUse.body.error).toBe('api_key_revoked');

    const expiring = await createKey(
      ['billing:read'],
      { name: 'To Expire', expiresAt: new Date(Date.now() + 60_000).toISOString() },
    );
    await ctx.pool.query("UPDATE api_keys SET expires_at = now() - interval '1 minute' WHERE id = $1", [expiring.id]);
    const expiredUse = await ctx.request
      .get('/gateway/billing/charges')
      .set('Authorization', `Bearer ${expiring.key}`);
    expect(expiredUse.status).toBe(401);
    expect(expiredUse.body.error).toBe('api_key_expired');

    const badKey = await ctx.request
      .get('/gateway/billing/charges')
      .set('Authorization', 'Bearer sk_not-a-real-api-key');
    expect(badKey.status).toBe(401);
    expect(badKey.body.error).toBe('invalid_api_key');
  });

  it('enforces an atomic sliding-window rate limit per API key', async () => {
    const { key } = await createKey(['billing:read'], { name: 'Rate Limited' });
    for (let i = 0; i < ctx.config.gatewayRateLimitMax; i += 1) {
      const ok = await ctx.request.get('/gateway/billing/charges').set('Authorization', `Bearer ${key}`);
      expect(ok.status).toBe(200);
    }
    const limited = await ctx.request.get('/gateway/billing/charges').set('Authorization', `Bearer ${key}`);
    expect(limited.status).toBe(429);
    expect(limited.body.error).toBe('rate_limited');
    expect(Number(limited.headers['retry-after'])).toBeGreaterThanOrEqual(1);

    // A different key has an independent window.
    const other = await createKey(['billing:read'], { name: 'Other Window' });
    const otherOk = await ctx.request
      .get('/gateway/billing/charges')
      .set('Authorization', `Bearer ${other.key}`);
    expect(otherOk.status).toBe(200);
  });

  it('records every blocked request type in the audit log', async () => {
    const rows = await ctx.pool.query<{ reason: string; org_id: string | null }>(
      "SELECT metadata->>'reason' AS reason, org_id FROM audit_logs WHERE action = 'gateway.request_blocked'",
    );
    const reasons = new Set(rows.rows.map((r) => r.reason));
    for (const reason of [
      'missing_api_key',
      'invalid_api_key',
      'api_key_revoked',
      'api_key_expired',
      'insufficient_scope',
      'service_not_found',
      'invalid_path',
      'rate_limited',
    ]) {
      expect(reasons).toContain(reason);
    }
    expect(rows.rows.some((r) => r.org_id === orgId)).toBe(true);
    // Never store key material or hashes in audit metadata.
    const leaked = await ctx.pool.query(
      "SELECT 1 FROM audit_logs WHERE metadata::text LIKE '%sk_%' LIMIT 1",
    );
    expect(leaked.rowCount).toBe(0);
  });

  describe('Billing verifies signature, issuer, audience and expiry', () => {
    const billing = () => supertest(billingApp);

    async function customIdentity(overrides: {
      issuer?: string;
      audience?: string;
      expiresAt?: number;
      claims?: Record<string, unknown>;
    }): Promise<string> {
      const now = Math.floor(Date.now() / 1000);
      return new SignJWT({
        token_use: 'gateway_identity',
        org_id: 'org-test',
        key_id: 'key-test',
        key_prefix: 'abcdef',
        resource_id: null,
        scopes: ['billing:read'],
        ...overrides.claims,
      })
        .setProtectedHeader({ alg: 'ES256', kid: ctx.runtime.signing.kid, typ: 'JWT' })
        .setIssuer(overrides.issuer ?? ctx.config.issuer)
        .setAudience(overrides.audience ?? 'billing')
        .setSubject('key-test')
        .setIssuedAt(now)
        .setExpirationTime(overrides.expiresAt ?? now + 30)
        .sign(ctx.runtime.signing.privateKey);
    }

    it('accepts a valid freshly signed identity and rejects missing/forged headers', async () => {
      const missing = await billing().get('/charges');
      expect(missing.status).toBe(401);
      expect(missing.body.error).toBe('missing_identity');

      const garbage = await billing().get('/charges').set('X-Sentinel-Identity', 'not-a-jwt');
      expect(garbage.status).toBe(401);
      expect(garbage.body.error).toBe('invalid_identity');

      const valid = await signGatewayIdentity(ctx.runtime.signing, ctx.config, {
        apiKeyId: 'key-test',
        orgId: 'org-test',
        keyPrefix: 'abcdef',
        resourceId: null,
        scopes: ['billing:read'],
        service: 'billing',
      });
      const ok = await billing().get('/charges').set('X-Sentinel-Identity', valid);
      expect(ok.status).toBe(200);
      expect(ok.body.identity.orgId).toBe('org-test');

      // Any other X-Sentinel-* header is rejected by Billing itself.
      const extraHeader = await billing()
        .get('/charges')
        .set('X-Sentinel-Identity', valid)
        .set('X-Sentinel-Org-Id', 'evil-org');
      expect(extraHeader.status).toBe(400);
      expect(extraHeader.body.error).toBe('unexpected_sentinel_headers');
    });

    it('rejects wrong issuer, wrong audience, expired tokens and wrong token_use', async () => {
      const wrongIssuer = await customIdentity({ issuer: 'evil-issuer' });
      expect((await billing().get('/charges').set('X-Sentinel-Identity', wrongIssuer)).status).toBe(401);

      const wrongAudience = await customIdentity({ audience: 'billing-other' });
      expect((await billing().get('/charges').set('X-Sentinel-Identity', wrongAudience)).status).toBe(401);

      const expired = await customIdentity({ expiresAt: Math.floor(Date.now() / 1000) - 5 });
      expect((await billing().get('/charges').set('X-Sentinel-Identity', expired)).status).toBe(401);

      const wrongUse = await customIdentity({ claims: { token_use: 'access' } });
      expect((await billing().get('/charges').set('X-Sentinel-Identity', wrongUse)).status).toBe(401);

      // A valid token signed by a different key is rejected by the JWKS.
      const { generateKeyPairSync } = await import('node:crypto');
      const attacker = generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const now = Math.floor(Date.now() / 1000);
      const wrongKey = await new SignJWT({
        token_use: 'gateway_identity',
        org_id: 'org-test',
        key_id: 'key-test',
        key_prefix: 'abcdef',
        resource_id: null,
        scopes: ['billing:read'],
      })
        .setProtectedHeader({ alg: 'ES256', kid: ctx.runtime.signing.kid, typ: 'JWT' })
        .setIssuer(ctx.config.issuer)
        .setAudience('billing')
        .setSubject('key-test')
        .setIssuedAt(now)
        .setExpirationTime(now + 30)
        .sign(attacker.privateKey);
      expect((await billing().get('/charges').set('X-Sentinel-Identity', wrongKey)).status).toBe(401);
    });
  });
});
