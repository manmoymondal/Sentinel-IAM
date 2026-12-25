import { AppError } from '../util/errors.js';
import { verifyAccessToken } from './tokens.js';
export function clientInfo(req) {
  return {
    ip: req.ip ?? null,
    userAgent:
      typeof req.headers['user-agent'] === 'string'
        ? req.headers['user-agent'].slice(0, 500)
        : null,
  };
}
export function blocklistKey(sessionId) {
  return `auth:blocklist:sid:${sessionId}`;
}
export function requireAuth(runtime) {
  return (req, _res, next) => {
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
export function hasFreshStepUp(auth, maxAgeSec, nowMs = Date.now()) {
  const nowSec = Math.floor(nowMs / 1000);
  return nowSec - auth.authTime <= maxAgeSec;
}
export function enforceStepUp(runtime, req) {
  const auth = req.auth;
  if (!auth) throw new AppError(401, 'missing_token', 'Authentication required');
  if (!hasFreshStepUp(auth, runtime.config.stepUpMaxAgeSec)) {
    throw new AppError(403, 'step_up_required', 'Verify again to perform this action', {
      details: { max_age_seconds: runtime.config.stepUpMaxAgeSec },
    });
  }
}
export function requireStepUp(runtime) {
  return (req, _res, next) => {
    try {
      enforceStepUp(runtime, req);
      next();
    } catch (err) {
      next(err);
    }
  };
}
