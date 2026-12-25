import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { Express } from 'express';
import supertest from 'supertest';
import { Redis } from 'ioredis';
import { loadConfig, type AppConfig } from '../../src/config.js';
import { createPool, type DbPool } from '../../src/db.js';
import { runMigrations } from '../../src/db/migrate.js';
import { createRuntime, type Runtime } from '../../src/runtime.js';
import { createApp } from '../../src/app.js';

export interface TestContext {
  dir: string;
  config: AppConfig;
  runtime: Runtime;
  app: Express;
  request: ReturnType<typeof supertest>;
  pool: DbPool;
  redis: Redis;
  close(): Promise<void>;
}

async function resetDatabaseAndRedis(config: AppConfig, migrationsDir?: string): Promise<void> {
  const adminPool = createPool(config.databaseUrl);
  const adminRedis = new Redis(config.redisUrl, { maxRetriesPerRequest: 2 });
  try {
    await runMigrations(adminPool, migrationsDir);
    await adminPool.query(`
      TRUNCATE TABLE
        role_assignments, api_keys, members, resources, organizations,
        refresh_tokens, sessions, webauthn_credentials, user_totp,
        audit_logs, gateway_services, users
      RESTART IDENTITY CASCADE
    `);
    await adminPool.query('ALTER SEQUENCE audit_logs_seq_seq RESTART WITH 1');
    await adminRedis.flushdb();
    await rm(config.checkpointDir, { recursive: true, force: true });
  } finally {
    adminRedis.disconnect();
    await adminPool.end().catch(() => undefined);
  }
}

export async function createTestContext(overrides: Partial<AppConfig> = {}): Promise<TestContext> {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'sentinel-iam-test-'));
  const base = loadConfig(process.env);
  const config: AppConfig = {
    ...base,
    env: 'test',
    cookieSecure: false,
    dataDir: dir,
    signingKeysDir: path.join(dir, 'keys'),
    checkpointDir: path.join(dir, 'checkpoints'),
    corsOrigins: [],
    billingServiceUrl: 'http://127.0.0.1:9',
    ...overrides,
  };

  await resetDatabaseAndRedis(config);
  const runtime = await createRuntime(config);
  const app = createApp(runtime);
  const request = supertest(app);

  return {
    dir,
    config,
    runtime,
    app,
    request,
    pool: runtime.pool,
    redis: runtime.redis,
    async close() {
      await runtime.close();
      await rm(dir, { recursive: true, force: true });
    },
  };
}

export function extractCookie(res: supertest.Response, name: string): string | undefined {
  const raw = res.headers['set-cookie'];
  const cookies = Array.isArray(raw) ? raw : raw ? [raw] : [];
  const match = cookies.find((cookie) => cookie.startsWith(`${name}=`));
  if (!match) return undefined;
  const pair = match.split(';')[0]!;
  return pair;
}

export function cookieValue(res: supertest.Response, name: string): string | undefined {
  const pair = extractCookie(res, name);
  return pair?.slice(name.length + 1);
}

export function rawSetCookie(res: supertest.Response, name: string): string | undefined {
  const raw = res.headers['set-cookie'];
  const cookies = Array.isArray(raw) ? raw : raw ? [raw] : [];
  return cookies.find((cookie) => cookie.startsWith(`${name}=`));
}

let userCounter = 0;

export function uniqueEmail(prefix = 'user'): string {
  userCounter += 1;
  return `${prefix}-${Date.now()}-${userCounter}@example.com`;
}

export const DEFAULT_PASSWORD = 'Correct-Horse-1!';

export interface LoggedInUser {
  email: string;
  password: string;
  userId: string;
  token: string;
  cookie: string;
  sessionId: string;
}

export async function registerUser(
  ctx: TestContext,
  email = uniqueEmail(),
  password = DEFAULT_PASSWORD,
  displayName = 'Test User',
): Promise<{ id: string; email: string }> {
  const res = await ctx.request
    .post('/auth/register')
    .send({ email, password, displayName });
  if (res.status !== 201) {
    throw new Error(`register failed: ${res.status} ${JSON.stringify(res.body)}`);
  }
  return res.body.user as { id: string; email: string };
}

export async function loginUser(
  ctx: TestContext,
  email: string,
  password = DEFAULT_PASSWORD,
  extra: Record<string, unknown> = {},
): Promise<LoggedInUser> {
  const res = await ctx.request.post('/auth/login').send({ email, password, ...extra });
  if (res.status !== 200) {
    throw new Error(`login failed: ${res.status} ${JSON.stringify(res.body)}`);
  }
  const cookie = extractCookie(res, ctx.config.cookieName);
  if (!cookie) throw new Error('login did not set refresh cookie');
  return {
    email,
    password,
    userId: res.body.user.id as string,
    token: res.body.accessToken as string,
    cookie,
    sessionId: res.body.sessionId as string,
  };
}

export async function registerAndLogin(
  ctx: TestContext,
  email = uniqueEmail(),
  password = DEFAULT_PASSWORD,
): Promise<LoggedInUser> {
  await registerUser(ctx, email, password);
  return loginUser(ctx, email, password);
}

export async function createOrganization(
  ctx: TestContext,
  token: string,
  name = 'Acme',
): Promise<{ id: string; name: string; slug: string }> {
  const res = await ctx.request
    .post('/organizations')
    .set('Authorization', `Bearer ${token}`)
    .send({ name });
  if (res.status !== 201) {
    throw new Error(`create org failed: ${res.status} ${JSON.stringify(res.body)}`);
  }
  return res.body.organization as { id: string; name: string; slug: string };
}

export async function createEnvironment(
  ctx: TestContext,
  token: string,
  orgId: string,
  name: string,
  options: { isProduction?: boolean; slug?: string } = {},
): Promise<{ id: string; name: string; isProduction: boolean }> {
  const res = await ctx.request
    .post(`/organizations/${orgId}/environments`)
    .set('Authorization', `Bearer ${token}`)
    .send({ name, ...options });
  if (res.status !== 201) {
    throw new Error(`create env failed: ${res.status} ${JSON.stringify(res.body)}`);
  }
  return res.body.resource;
}

export async function createProject(
  ctx: TestContext,
  token: string,
  environmentId: string,
  name: string,
  options: { slug?: string } = {},
): Promise<{ id: string; name: string; isProduction: boolean }> {
  const res = await ctx.request
    .post(`/environments/${environmentId}/projects`)
    .set('Authorization', `Bearer ${token}`)
    .send({ name, ...options });
  if (res.status !== 201) {
    throw new Error(`create project failed: ${res.status} ${JSON.stringify(res.body)}`);
  }
  return res.body.resource;
}
