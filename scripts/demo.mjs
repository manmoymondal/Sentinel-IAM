#!/usr/bin/env node
/**
 * End-to-end Sentinel IAM demo against a running stack.
 *
 *   node scripts/demo.mjs                 # against http://localhost:3000
 *   BASE_URL=http://localhost:3000 node scripts/demo.mjs
 *
 * With Docker Compose running: `docker compose exec iam npm run demo`.
 *
 * The script never prints passwords, refresh tokens, access tokens or full API keys.
 */
const BASE_URL = (process.env.BASE_URL ?? 'http://localhost:3000').replace(/\/+$/, '');

class HttpError extends Error {
  constructor(method, path, status, body) {
    super(
      `${method} ${path} failed with HTTP ${status}: ${typeof body === 'string' ? body : JSON.stringify(body)}`,
    );
    this.name = 'HttpError';
  }
}

async function api(method, path, options = {}) {
  const headers = {};
  if (options.token) headers.authorization = `Bearer ${options.token}`;
  if (options.cookie) headers.cookie = options.cookie;
  if (options.body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(`${BASE_URL}${path}`, {
    method,
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  let data;
  try {
    data = text.length > 0 ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return { status: res.status, data, headers: res.headers };
}

function expectStatus(res, method, path, allowed = [200, 201]) {
  if (!allowed.includes(res.status)) {
    throw new HttpError(method, path, res.status, res.data);
  }
  return res.data;
}

function refreshCookieFrom(res) {
  const rawList =
    typeof res.headers.getSetCookie === 'function'
      ? res.headers.getSetCookie()
      : [res.headers.get('set-cookie')].filter(Boolean);
  const cookie = rawList.find((entry) => entry.startsWith('sentinel_rt='));
  return cookie ? cookie.split(';')[0] : undefined;
}

async function main() {
  const unique = `${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
  const email = `demo-${unique}@example.com`;
  const password = 'Demo-Password-123!';

  console.log(`Sentinel IAM demo against ${BASE_URL}`);
  console.log('1. Checking service health...');
  const health = await api('GET', '/health');
  if (health.status !== 200) {
    throw new Error(
      `Sentinel IAM is not healthy at ${BASE_URL} (HTTP ${health.status}). Is the stack running?`,
    );
  }
  console.log(`   health: postgres=${health.data.postgres} redis=${health.data.redis}`);

  console.log('2. Registering and logging in a demo user...');
  expectStatus(
    await api('POST', '/auth/register', {
      body: { email, password, displayName: 'Demo User' },
    }),
    'POST',
    '/auth/register',
    [201],
  );
  const login = await api('POST', '/auth/login', { body: { email, password } });
  const loginBody = expectStatus(login, 'POST', '/auth/login');
  let cookie = refreshCookieFrom(login);
  if (!cookie) throw new Error('Login did not set the refresh cookie');
  console.log(`   logged in as ${loginBody.user.email} (amr=${loginBody.amr.join(',')})`);

  console.log('3. Rotating the refresh token...');
  const refreshed = await api('POST', '/auth/refresh', { cookie });
  const refreshedBody = expectStatus(refreshed, 'POST', '/auth/refresh');
  cookie = refreshCookieFrom(refreshed) ?? cookie;
  const token = refreshedBody.accessToken;
  console.log('   refresh token rotated; old refresh token is now single-use');

  console.log('4. Creating an organization, environments and a project...');
  const org = expectStatus(
    await api('POST', '/organizations', { token, body: { name: `Demo Org ${unique}` } }),
    'POST',
    '/organizations',
    [201],
  ).organization;
  const staging = expectStatus(
    await api('POST', `/organizations/${org.id}/environments`, {
      token,
      body: { name: 'Staging', slug: 'staging' },
    }),
    'POST',
    `/organizations/${org.id}/environments`,
    [201],
  ).resource;
  const production = expectStatus(
    await api('POST', `/organizations/${org.id}/environments`, {
      token,
      body: { name: 'Production', slug: 'production', isProduction: true },
    }),
    'POST',
    `/organizations/${org.id}/environments`,
    [201],
  ).resource;
  const stagingProject = expectStatus(
    await api('POST', `/environments/${staging.id}/projects`, {
      token,
      body: { name: 'Web App' },
    }),
    'POST',
    `/environments/${staging.id}/projects`,
    [201],
  ).resource;
  const productionProject = expectStatus(
    await api('POST', `/environments/${production.id}/projects`, {
      token,
      body: { name: 'Billing API' },
    }),
    'POST',
    `/environments/${production.id}/projects`,
    [201],
  ).resource;
  console.log(`   organization ${org.slug}: staging + production environments, 2 projects`);

  console.log('5. Creating a scoped API key and calling Billing through the gateway...');
  const keyBody = expectStatus(
    await api('POST', `/organizations/${org.id}/api-keys`, {
      token,
      body: { name: 'Demo Billing Key', scopes: ['billing:read', 'billing:write'] },
    }),
    'POST',
    `/organizations/${org.id}/api-keys`,
    [201],
  );
  console.log(`   API key issued once (prefix ${keyBody.apiKey.keyPrefix}...)`);
  const apiKey = keyBody.key;

  const before = expectStatus(
    await api('GET', '/gateway/billing/charges', { token: apiKey }),
    'GET',
    '/gateway/billing/charges',
  );
  expectStatus(
    await api('POST', '/gateway/billing/charges', {
      token: apiKey,
      body: { amount: 42.5, currency: 'USD', description: 'Sentinel demo charge' },
    }),
    'POST',
    '/gateway/billing/charges',
    [201],
  );
  const after = expectStatus(
    await api('GET', '/gateway/billing/charges', { token: apiKey }),
    'GET',
    '/gateway/billing/charges',
  );
  console.log(
    `   Billing sees org ${after.identity.orgId}: charges ${before.charges.length} -> ${after.charges.length}`,
  );
  if (after.identity.orgId !== org.id) throw new Error('Billing identity org mismatch');

  console.log('6. Creating and verifying a signed audit checkpoint...');
  const checkpoint = expectStatus(
    await api('POST', '/audit-logs/checkpoint', { token }),
    'POST',
    '/audit-logs/checkpoint',
    [201],
  ).checkpoint;
  let verify = expectStatus(
    await api('GET', '/audit-logs/verify', { token }),
    'GET',
    '/audit-logs/verify',
  );
  if (!verify.ok) throw new Error(`Audit verification failed: ${JSON.stringify(verify.errors)}`);
  console.log(
    `   checkpoint seq=${checkpoint.seq} signatureValid=${verify.checkpoint.signatureValid} checkedRows=${verify.checkedRows}`,
  );

  console.log('7. Re-verifying with step-up and deleting a Production project...');
  const stepped = expectStatus(
    await api('POST', '/auth/step-up', { token, body: { password } }),
    'POST',
    '/auth/step-up',
  );
  const steppedToken = stepped.accessToken;
  expectStatus(
    await api('DELETE', `/resources/${productionProject.id}`, { token: steppedToken }),
    'DELETE',
    `/resources/${productionProject.id}`,
  );
  console.log(
    `   step-up amr=${stepped.amr.join(',')}; Production project deleted; Staging project ${stagingProject.name} still exists (${stagingProject.id})`,
  );

  verify = expectStatus(
    await api('GET', '/audit-logs/verify', { token: steppedToken }),
    'GET',
    '/audit-logs/verify',
  );
  if (!verify.ok) throw new Error(`Audit verification failed: ${JSON.stringify(verify.errors)}`);
  console.log(
    `   audit chain still valid: head seq=${verify.chainHead.seq}, checkpoint anchored at seq=${verify.checkpoint.seq}`,
  );
  console.log('Demo complete.');
}

main().catch((err) => {
  if (err instanceof HttpError) {
    console.error(`Demo failed: ${err.message}`);
  } else {
    console.error(`Demo failed: ${err instanceof Error ? err.message : String(err)}`);
  }
  process.exit(1);
});
