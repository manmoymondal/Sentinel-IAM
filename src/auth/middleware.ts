import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { Runtime } from '../runtime.js';
import { AppError } from '../util/errors.js';
import { verifyAccessToken } from './tokens.js';

export function clientInfo(req: Request): { ip: string | null; userAgent: string | null } {
  return {
    ip: req.ip ?? null,
    userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'].slice(0, 500) : null,
  };
}

export function blocklistKey(sessionId: string): string {
  return `auth:blocklist:sid:${sessionId}`;
}

export function requireAuth(runtime: Runtime): RequestHandler {
  return (req: Request, _res: Response, next: NextFunction) => {
    void (async () => {
      const header = req.headers.authorization;
      if (typeof header !== 'string' || !header.toLowerCase().startsWith('bearer ')) {
        throw new AppError(401, 'missing_token', 'A Bearer access token is required');
      }
      const token = header.slice(7).trim();
      if (!token) throw new AppError(401, 'missing_token', 'A Bearer access token is required');

      let auth;
      try {
        auth = await verifyAccessToken(runtime.signing, runtime.config, token);
      } catch {
        throw new AppError(401, 'invalid_token', 'Access token is invalid or expired');
      }

      const blocked = await runtime.redis.exists(blocklistKey(auth.sessionId));
      if (blocked === 1) {
        throw new AppError(401, 'token_revoked', 'The session for this token has been revoked');
      }

      req.auth = auth;
      next();
    })().catch(next);
  };
}

export function hasFreshStepUp(auth: { authTime: number }, maxAgeSec: number, nowMs = Date.now()): boolean {
  const nowSec = Math.floor(nowMs / 1000);
  return nowSec - auth.authTime <= maxAgeSec;
}

export function enforceStepUp(runtime: Runtime, req: Request): void {
  const auth = req.auth;
  if (!auth) throw new AppError(401, 'missing_token', 'Authentication required');
  if (!hasFreshStepUp(auth, runtime.config.stepUpMaxAgeSec)) {
    throw new AppError(403, 'step_up_required', 'Verify again to perform this action', {
      details: { max_age_seconds: runtime.config.stepUpMaxAgeSec },
    });
  }
}

export function requireStepUp(runtime: Runtime): RequestHandler {
  return (req: Request, _res: Response, next: NextFunction) => {
    try {
      enforceStepUp(runtime, req);
      next();
    } catch (err) {
      next(err);
    }
  };
}
