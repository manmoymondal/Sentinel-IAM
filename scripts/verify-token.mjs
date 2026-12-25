#!/usr/bin/env node
/**
 * Verify a Sentinel IAM access token using ONLY the public JWKS (or a public JWK/JWKS file).
 *
 * Usage:
 *   node scripts/verify-token.mjs <token> <jwks-url-or-file> [issuer] [audience]
 *
 * Examples:
 *   node scripts/verify-token.mjs "$TOKEN" http://localhost:3000/.well-known/jwks.json
 *   node scripts/verify-token.mjs "$TOKEN" ./jwks.json sentinel-iam sentinel-api
 */
import { readFile } from 'node:fs/promises';
import { createLocalJWKSet, createRemoteJWKSet, jwtVerify } from 'jose';

const [, , token, jwksLocation, issuer = 'sentinel-iam', audience = 'sentinel-api'] = process.argv;

if (!token || !jwksLocation) {
  console.error('Usage: node scripts/verify-token.mjs <token> <jwks-url-or-file> [issuer] [audience]');
  process.exit(2);
}

async function loadKeySet(location) {
  if (/^https?:\/\//i.test(location)) {
    return createRemoteJWKSet(new URL(location));
  }
  const raw = await readFile(location, 'utf8');
  const parsed = JSON.parse(raw);
  const jwks = parsed.keys ? parsed : { keys: [parsed] };
  return createLocalJWKSet(jwks);
}

try {
  const jwks = await loadKeySet(jwksLocation);
  const { payload, protectedHeader } = await jwtVerify(token, jwks, {
    issuer,
    audience,
    algorithms: ['ES256'],
    clockTolerance: 0,
  });
  console.log(
    JSON.stringify(
      {
        valid: true,
        alg: protectedHeader.alg,
        kid: protectedHeader.kid,
        claims: payload,
      },
      null,
      2,
    ),
  );
} catch (err) {
  console.error('Token verification failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
}
