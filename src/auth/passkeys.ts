import { Router, type Request, type Response } from 'express';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { z } from 'zod';
import type { Runtime } from '../runtime.js';
import { withTransaction, isPgError } from '../db.js';
import { AppError } from '../util/errors.js';
import { normalizeEmail } from '../util/crypto.js';
import { appendAudit } from '../audit/chain.js';
import { clientInfo, requireAuth } from './middleware.js';
import {
  createSessionAndRefreshToken,
  setRefreshCookie,
  signAccessTokenForSession,
} from './sessions.js';

interface UserRow {
  id: string;
  email: string;
  display_name: string | null;
}

interface CredentialRow {
  id: string;
  user_id: string;
  credential_id: string;
  public_key: Buffer;
  counter: string;
  transports: string[];
  name: string | null;
  created_at: Date;
}

const registerVerifySchema = z.object({
  credential: z.any(),
  name: z.string().trim().min(1).max(100).optional(),
});

const loginOptionsSchema = z.object({
  email: z.string().trim().toLowerCase().min(3).max(254),
});

const loginVerifySchema = z.object({
  email: z.string().trim().toLowerCase().min(3).max(254),
  credential: z.any(),
});

const REG_CHALLENGE_PREFIX = 'webauthn:reg:';
const LOGIN_CHALLENGE_PREFIX = 'webauthn:login:';
const CHALLENGE_TTL_SEC = 300;

class SignCountRegressionError extends Error {}

function extractClientDataChallenge(credential: unknown): string {
  const candidate = credential as { response?: { clientDataJSON?: unknown } } | null;
  const clientDataJSON = candidate?.response?.clientDataJSON;
  if (typeof clientDataJSON !== 'string' || clientDataJSON.length === 0) {
    throw new AppError(400, 'invalid_passkey_response', 'Passkey response is malformed');
  }
  try {
    const parsed = JSON.parse(Buffer.from(clientDataJSON, 'base64url').toString('utf8')) as {
      challenge?: unknown;
    };
    if (typeof parsed.challenge !== 'string' || parsed.challenge.length < 16) {
      throw new Error('missing challenge');
    }
    return parsed.challenge;
  } catch {
    throw new AppError(400, 'invalid_passkey_response', 'Passkey client data is malformed');
  }
}

export function createPasskeyRouter(runtime: Runtime): Router {
  const router = Router();
  const { pool, redis, config } = runtime;
  const auth = requireAuth(runtime);

  // ------------------------------------------------- registration (logged in)
  router.post('/register/options', auth, async (req: Request, res: Response) => {
    const authCtx = req.auth!;
    const userResult = await pool.query<UserRow>('SELECT * FROM users WHERE id = $1', [authCtx.userId]);
    const user = userResult.rows[0];
    if (!user) throw new AppError(401, 'invalid_token', 'Account no longer exists');

    const existing = await pool.query<CredentialRow>(
      'SELECT * FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at ASC',
      [user.id],
    );

    const options = await generateRegistrationOptions({
      rpName: config.webauthnRpName,
      rpID: config.webauthnRpId,
      userName: user.email,
      userID: new TextEncoder().encode(user.id),
      userDisplayName: user.display_name ?? user.email,
      attestationType: 'none',
      excludeCredentials: existing.rows.map((row) => ({
        id: row.credential_id,
        transports: row.transports,
      })),
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'required',
      },
    });

    await redis.set(
      `${REG_CHALLENGE_PREFIX}${user.id}:${options.challenge}`,
      '1',
      'EX',
      CHALLENGE_TTL_SEC,
    );
    res.json(options);
  });

  router.post('/register/verify', auth, async (req: Request, res: Response) => {
    const authCtx = req.auth!;
    const body = registerVerifySchema.parse(req.body);
    const credential = body.credential as RegistrationResponseJSON;
    const challenge = extractClientDataChallenge(credential);

    // Single-use: GETDEL consumes the challenge whether verification succeeds or fails.
    const consumed = await redis.getdel(`${REG_CHALLENGE_PREFIX}${authCtx.userId}:${challenge}`);
    if (!consumed) {
      throw new AppError(400, 'challenge_invalid', 'Passkey challenge is invalid, expired or already used');
    }

    let verification;
    try {
      verification = await verifyRegistrationResponse({
        response: credential,
        expectedChallenge: challenge,
        expectedOrigin: config.webauthnOrigin,
        expectedRPID: config.webauthnRpId,
        requireUserVerification: true,
      });
    } catch {
      throw new AppError(400, 'passkey_verification_failed', 'Passkey registration could not be verified');
    }
    if (!verification.verified || !verification.registrationInfo) {
      throw new AppError(400, 'passkey_verification_failed', 'Passkey registration could not be verified');
    }

    const info = verification.registrationInfo;
    const cred = info.credential;
    const info_ = clientInfo(req);

    let saved: { id: string; name: string | null; created_at: Date };
    try {
      const inserted = await pool.query<{ id: string; name: string | null; created_at: Date }>(
        `INSERT INTO webauthn_credentials
           (user_id, credential_id, public_key, counter, transports, name, device_type, backed_up)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         RETURNING id, name, created_at`,
        [
          authCtx.userId,
          cred.id,
          Buffer.from(cred.publicKey),
          cred.counter,
          cred.transports ?? [],
          body.name ?? 'Passkey',
          info.credentialDeviceType,
          info.credentialBackedUp,
        ],
      );
      saved = inserted.rows[0]!;
    } catch (err) {
      if (isPgError(err, '23505')) {
        throw new AppError(409, 'credential_exists', 'This passkey is already registered');
      }
      throw err;
    }

    await appendAudit(pool, {
      actorType: 'user',
      actorId: authCtx.userId,
      action: 'auth.passkey_registered',
      resourceType: 'webauthn_credential',
      resourceId: saved.id,
      metadata: { name: saved.name, deviceType: info.credentialDeviceType, backedUp: info.credentialBackedUp },
      ...info_,
    });

    res.status(201).json({
      id: saved.id,
      name: saved.name,
      createdAt: new Date(saved.created_at).toISOString(),
    });
  });

  // ------------------------------------------------------------- login options
  router.post('/login/options', async (req: Request, res: Response) => {
    const body = loginOptionsSchema.parse(req.body);
    const email = normalizeEmail(body.email);
    const userResult = await pool.query<UserRow>('SELECT * FROM users WHERE lower(email) = lower($1)', [
      email,
    ]);
    const user = userResult.rows[0];
    let credentials: CredentialRow[] = [];
    if (user) {
      const credResult = await pool.query<CredentialRow>(
        'SELECT * FROM webauthn_credentials WHERE user_id = $1 ORDER BY created_at ASC',
        [user.id],
      );
      credentials = credResult.rows;
    }

    const options = await generateAuthenticationOptions({
      rpID: config.webauthnRpId,
      allowCredentials:
        credentials.length > 0
          ? credentials.map((row) => ({ id: row.credential_id, transports: row.transports }))
          : undefined,
      userVerification: 'required',
    });

    // For unknown accounts we still store a challenge with a null user so the response shape
    // is identical; verification will fail closed.
    await redis.set(
      `${LOGIN_CHALLENGE_PREFIX}${options.challenge}`,
      JSON.stringify({ userId: user?.id ?? null }),
      'EX',
      CHALLENGE_TTL_SEC,
    );
    res.json(options);
  });

  // -------------------------------------------------------------- login verify
  router.post('/login/verify', async (req: Request, res: Response) => {
    const body = loginVerifySchema.parse(req.body);
    const email = normalizeEmail(body.email);
    const credential = body.credential as AuthenticationResponseJSON;
    const challenge = extractClientDataChallenge(credential);

    const consumed = await redis.getdel(`${LOGIN_CHALLENGE_PREFIX}${challenge}`);
    if (!consumed) {
      throw new AppError(400, 'challenge_invalid', 'Passkey challenge is invalid, expired or already used');
    }
    let stored: { userId: string | null };
    try {
      stored = JSON.parse(consumed) as { userId: string | null };
    } catch {
      throw new AppError(400, 'challenge_invalid', 'Passkey challenge data is invalid');
    }
    if (!stored.userId) throw new AppError(401, 'invalid_credentials', 'Passkey login failed');

    const userResult = await pool.query<UserRow>('SELECT * FROM users WHERE lower(email) = lower($1)', [
      email,
    ]);
    const user = userResult.rows[0];
    if (!user || user.id !== stored.userId) {
      throw new AppError(401, 'invalid_credentials', 'Passkey login failed');
    }

    const info_ = clientInfo(req);
    const authTime = new Date();
    let sessionResult;
    try {
      sessionResult = await withTransaction(pool, async (client) => {
        const credResult = await client.query<CredentialRow>(
          `SELECT * FROM webauthn_credentials
           WHERE user_id = $1 AND credential_id = $2
           FOR UPDATE`,
          [user.id, credential.id],
        );
        const row = credResult.rows[0];
        if (!row) throw new AppError(401, 'invalid_credentials', 'Passkey login failed');

        let verification;
        try {
          verification = await verifyAuthenticationResponse({
            response: credential,
            expectedChallenge: challenge,
            expectedOrigin: config.webauthnOrigin,
            expectedRPID: config.webauthnRpId,
            credential: {
              id: row.credential_id,
              publicKey: new Uint8Array(row.public_key),
              counter: Number(row.counter),
              transports: row.transports,
            },
            requireUserVerification: true,
          });
        } catch (err) {
          // The library rejects sign-count regressions itself; surface them distinctly.
          if (err instanceof Error && /counter/i.test(err.message)) {
            throw new SignCountRegressionError();
          }
          throw new AppError(401, 'invalid_credentials', 'Passkey login failed');
        }
        if (!verification.verified) throw new AppError(401, 'invalid_credentials', 'Passkey login failed');

        const storedCounter = Number(row.counter);
        const newCounter = verification.authenticationInfo.newCounter;
        if ((storedCounter > 0 || newCounter > 0) && newCounter <= storedCounter) {
          throw new SignCountRegressionError();
        }

        await client.query(
          `UPDATE webauthn_credentials
           SET counter = $1, last_used_at = now()
           WHERE id = $2`,
          [newCounter, row.id],
        );

        const session = await createSessionAndRefreshToken(client, {
          userId: user.id,
          amr: ['passkey'],
          authTime,
          ip: info_.ip,
          userAgent: info_.userAgent,
          refreshTokenTtlSec: config.refreshTokenTtlSec,
        });

        await appendAudit(
          pool,
          {
            actorType: 'user',
            actorId: user.id,
            action: 'auth.login',
            resourceType: 'session',
            resourceId: session.sessionId,
            metadata: { method: 'passkey', amr: ['passkey'], credentialId: row.id },
            ...info_,
          },
          client,
        );
        return session;
      });
    } catch (err) {
      if (err instanceof SignCountRegressionError) {
        await appendAudit(pool, {
          actorType: 'system',
          actorId: null,
          action: 'auth.passkey_sign_count_rejected',
          resourceType: 'user',
          resourceId: user.id,
          metadata: { severity: 'high', credentialId: credential.id },
          ...info_,
        });
        throw new AppError(401, 'sign_count_regression', 'Passkey sign count did not increase');
      }
      throw err;
    }

    const access = await signAccessTokenForSession(runtime, {
      user_id: user.id,
      id: sessionResult.sessionId,
      auth_time: authTime,
      amr: ['passkey'],
    });
    setRefreshCookie(res, sessionResult.refreshToken, config);
    res.json({
      accessToken: access.token,
      tokenType: 'Bearer',
      expiresIn: access.expiresIn,
      authTime: access.authTime,
      amr: access.amr,
      sessionId: sessionResult.sessionId,
      user: { id: user.id, email: user.email, displayName: user.display_name },
    });
  });

  return router;
}
