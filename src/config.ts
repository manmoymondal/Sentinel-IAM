import path from 'node:path';

export interface AppConfig {
  env: string;
  port: number;
  databaseUrl: string;
  redisUrl: string;
  issuer: string;
  apiAudience: string;
  accessTokenTtlSec: number;
  refreshTokenTtlSec: number;
  /** Requests that arrived before/at the rotation timestamp may be treated as the concurrent loser. */
  refreshConcurrencyWindowMs: number;
  loginMaxFailures: number;
  loginFailureWindowSec: number;
  cookieName: string;
  cookiePath: string;
  cookieSecure: boolean;
  cookieSameSite: 'strict' | 'lax' | 'none';
  dataDir: string;
  signingKeysDir: string;
  checkpointDir: string;
  totpEncryptionKey?: string;
  stepUpMaxAgeSec: number;
  webauthnRpId: string;
  webauthnRpName: string;
  webauthnOrigin: string;
  totpIssuer: string;
  gatewayRateLimitMax: number;
  gatewayRateLimitWindowMs: number;
  gatewayIdentityTtlSec: number;
  billingServiceUrl: string;
  billingPort: number;
  jwksUrl: string;
  corsOrigins: string[];
  trustProxy: boolean;
}

function intEnv(env: NodeJS.ProcessEnv, name: string, fallback: number): number {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  const n = Number.parseInt(raw, 10);
  if (!Number.isFinite(n) || n < 0) throw new Error(`Invalid integer for ${name}`);
  return n;
}

function boolEnv(env: NodeJS.ProcessEnv, name: string, fallback: boolean): boolean {
  const raw = env[name];
  if (raw === undefined || raw === '') return fallback;
  return raw === 'true' || raw === '1';
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const nodeEnv = env.NODE_ENV ?? 'development';
  const dataDir = path.resolve(env.DATA_DIR ?? './data');
  const corsRaw = env.CORS_ORIGINS ?? '';
  const corsOrigins = corsRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  const sameSiteRaw = (env.COOKIE_SAME_SITE ?? 'strict').toLowerCase();
  const cookieSameSite: AppConfig['cookieSameSite'] =
    sameSiteRaw === 'lax' || sameSiteRaw === 'none' || sameSiteRaw === 'strict'
      ? sameSiteRaw
      : 'strict';

  return {
    env: nodeEnv,
    port: intEnv(env, 'PORT', 3000),
    databaseUrl: env.DATABASE_URL ?? 'postgres://sentinel:sentinel@localhost:5432/sentinel',
    redisUrl: env.REDIS_URL ?? 'redis://localhost:6379',
    issuer: env.ISSUER ?? 'sentinel-iam',
    apiAudience: env.API_AUDIENCE ?? 'sentinel-api',
    accessTokenTtlSec: intEnv(env, 'ACCESS_TOKEN_TTL_SEC', 15 * 60),
    refreshTokenTtlSec: intEnv(env, 'REFRESH_TOKEN_TTL_SEC', 30 * 24 * 60 * 60),
    refreshConcurrencyWindowMs: intEnv(env, 'REFRESH_CONCURRENCY_WINDOW_MS', 100),
    loginMaxFailures: intEnv(env, 'LOGIN_MAX_FAILURES', 5),
    loginFailureWindowSec: intEnv(env, 'LOGIN_FAILURE_WINDOW_SEC', 15 * 60),
    cookieName: env.REFRESH_COOKIE_NAME ?? 'sentinel_rt',
    cookiePath: env.REFRESH_COOKIE_PATH ?? '/auth',
    cookieSecure: boolEnv(env, 'COOKIE_SECURE', nodeEnv === 'production'),
    cookieSameSite,
    dataDir,
    signingKeysDir: path.resolve(env.SIGNING_KEYS_DIR ?? path.join(dataDir, 'keys')),
    checkpointDir: path.resolve(env.CHECKPOINT_DIR ?? path.join(dataDir, 'checkpoints')),
    totpEncryptionKey: env.TOTP_ENCRYPTION_KEY,
    stepUpMaxAgeSec: intEnv(env, 'STEP_UP_MAX_AGE_SEC', 5 * 60),
    webauthnRpId: env.WEBAUTHN_RP_ID ?? 'localhost',
    webauthnRpName: env.WEBAUTHN_RP_NAME ?? 'Sentinel IAM',
    webauthnOrigin: env.WEBAUTHN_ORIGIN ?? 'http://localhost:3000',
    totpIssuer: env.TOTP_ISSUER ?? 'Sentinel IAM',
    gatewayRateLimitMax: intEnv(env, 'GATEWAY_RATE_LIMIT_MAX', 60),
    gatewayRateLimitWindowMs: intEnv(env, 'GATEWAY_RATE_LIMIT_WINDOW_MS', 60_000),
    gatewayIdentityTtlSec: intEnv(env, 'GATEWAY_IDENTITY_TTL_SEC', 30),
    billingServiceUrl: env.BILLING_SERVICE_URL ?? 'http://billing:4001',
    billingPort: intEnv(env, 'BILLING_PORT', 4001),
    jwksUrl: env.JWKS_URL ?? 'http://localhost:3000/.well-known/jwks.json',
    corsOrigins,
    trustProxy: boolEnv(env, 'TRUST_PROXY', false),
  };
}
