import { randomUUID } from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
export async function signAccessToken(signing, config, input) {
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
export async function verifyAccessToken(signing, config, token) {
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
    amr: amr,
    authTime,
    issuedAt: iat,
    expiresAt: exp,
    jti,
    token,
  };
}
/**
 * Short-lived signed identity forwarded by the gateway to a registered upstream service.
 * It is signed with the same ES256 key published on the JWKS endpoint, but uses a
 * service-specific audience and a distinct token_use claim.
 */
export async function signGatewayIdentity(signing, config, input) {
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
