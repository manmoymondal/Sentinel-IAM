import { randomUUID } from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
import type { AppConfig } from '../config.js';
import type { SigningKey } from '../keys.js';

export interface AuthContext {
  userId: string;
  sessionId: string;
  amr: string[];
  authTime: number;
  issuedAt: number;
  expiresAt: number;
  jti: string;
  token: string;
}

export interface AccessTokenInput {
  userId: string;
  sessionId: string;
  amr: string[];
  authTime: number; // epoch seconds
  now?: number;
}

export async function signAccessToken(
  signing: SigningKey,
  config: AppConfig,
  input: AccessTokenInput,
): Promise<{ token: string; expiresIn: number; issuedAt: number; expiresAt: number }> {
  const now = input.now ?? Math.floor(Date.now() / 1000);
  const expiresAt = now + config.accessTokenTtlSec;
  const jti = randomUUID();
  const token = await new SignJWT({
    sid: input.sessionId,
    amr: input.amr,
    auth_time: input.authTime,
    jti,
  })
    .setProtectedHeader({ alg: 'ES256', kid: signing.kid, typ: 'JWT' })
    .setIssuer(config.issuer)
    .setAudience(config.apiAudience)
    .setSubject(input.userId)
    .setIssuedAt(now)
    .setExpirationTime(expiresAt)
    .sign(signing.privateKey);

  return { token, expiresIn: config.accessTokenTtlSec, issuedAt: now, expiresAt };
}

export async function verifyAccessToken(
  signing: SigningKey,
  config: AppConfig,
  token: string,
): Promise<AuthContext> {
  const { payload, protectedHeader } = await jwtVerify(token, signing.publicKey, {
    issuer: config.issuer,
    audience: config.apiAudience,
    algorithms: ['ES256'],
    clockTolerance: 0,
  });
  if (protectedHeader.kid !== signing.kid) throw new Error('Unknown signing key');

  const { sub, sid, amr, auth_time: authTime, iat, exp, jti } = payload;
  if (
    typeof sub !== 'string' ||
    typeof sid !== 'string' ||
    !Array.isArray(amr) ||
    !amr.every((item) => typeof item === 'string') ||
    typeof authTime !== 'number' ||
    typeof iat !== 'number' ||
    typeof exp !== 'number' ||
    typeof jti !== 'string'
  ) {
    throw new Error('Malformed access token claims');
  }

  return {
    userId: sub,
    sessionId: sid,
    amr: amr as string[],
    authTime,
    issuedAt: iat,
    expiresAt: exp,
    jti,
    token,
  };
}

export interface GatewayIdentityInput {
  apiKeyId: string;
  orgId: string;
  keyPrefix: string;
  resourceId: string | null;
  scopes: string[];
  service: string;
  now?: number;
}

/**
 * Short-lived signed identity forwarded by the gateway to a registered upstream service.
 * It is signed with the same ES256 key published on the JWKS endpoint, but uses a
 * service-specific audience and a distinct token_use claim.
 */
export async function signGatewayIdentity(
  signing: SigningKey,
  config: AppConfig,
  input: GatewayIdentityInput,
): Promise<string> {
  const now = input.now ?? Math.floor(Date.now() / 1000);
  return new SignJWT({
    org_id: input.orgId,
    key_id: input.apiKeyId,
    key_prefix: input.keyPrefix,
    resource_id: input.resourceId,
    scopes: input.scopes,
    token_use: 'gateway_identity',
  })
    .setProtectedHeader({ alg: 'ES256', kid: signing.kid, typ: 'JWT' })
    .setIssuer(config.issuer)
    .setAudience(input.service)
    .setSubject(input.apiKeyId)
    .setJti(randomUUID())
    .setIssuedAt(now)
    .setExpirationTime(now + config.gatewayIdentityTtlSec)
    .sign(signing.privateKey);
}
