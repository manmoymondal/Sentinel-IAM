import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response } from 'express';
import type { Runtime } from './runtime.js';
import { publicJwks } from './keys.js';
import { createAuthRouter } from './auth/routes.js';
import { createPasskeyRouter } from './auth/passkeys.js';
import { createAuthzRouter } from './authz/routes.js';
import { createApiKeyRouter } from './apikeys/routes.js';
import { createAuditRouter } from './audit/routes.js';
import { createGatewayMiddleware } from './gateway/gateway.js';
import { errorHandler, notFoundHandler } from './util/errors.js';

export function createApp(runtime: Runtime): express.Express {
  const { config } = runtime;
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.trustProxy ? 1 : false);

  // Conservative security headers on every response.
  app.use((req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (req.path === '/.well-known/jwks.json') {
      res.setHeader('Cache-Control', 'public, max-age=300');
    } else {
      res.setHeader('Cache-Control', 'no-store');
    }
    next();
  });

  // Strict CORS: only configured origins receive CORS headers.
  app.use((req: Request, res: Response, next: NextFunction) => {
    const origin = req.headers.origin;
    const allowed = typeof origin === 'string' && config.corsOrigins.includes(origin);
    if (allowed) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, X-API-Key');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
      res.setHeader('Vary', 'Origin');
    }
    if (req.method === 'OPTIONS') {
      if (allowed) {
        res.status(204).end();
      } else if (origin) {
        res.status(403).json({ error: 'cors_origin_denied', message: 'Origin is not allowed' });
      } else {
        res.status(204).end();
      }
      return;
    }
    next();
  });

  app.use(cookieParser());

  // Gateway must run before JSON body parsing: it streams the raw request to upstream.
  app.use('/gateway', createGatewayMiddleware(runtime));

  app.use(express.json({ limit: '100kb' }));

  app.get('/', (_req: Request, res: Response) => {
    res.json({
      service: 'sentinel-iam',
      version: '1.0.0',
      health: '/health',
      jwks: '/.well-known/jwks.json',
    });
  });

  app.get('/health', async (_req: Request, res: Response) => {
    const checks = await Promise.allSettled([
      runtime.pool.query('SELECT 1'),
      runtime.redis.ping(),
    ]);
    const postgresOk = checks[0].status === 'fulfilled';
    const redisOk = checks[1].status === 'fulfilled';
    const ok = postgresOk && redisOk;
    res.status(ok ? 200 : 503).json({
      status: ok ? 'ok' : 'degraded',
      postgres: postgresOk ? 'ok' : 'error',
      redis: redisOk ? 'ok' : 'error',
    });
  });

  app.get('/.well-known/jwks.json', (_req: Request, res: Response) => {
    res.json(publicJwks(runtime.signing));
  });

  app.use('/auth/passkeys', createPasskeyRouter(runtime));
  app.use('/auth', createAuthRouter(runtime));
  app.use('/', createAuthzRouter(runtime));
  app.use('/', createApiKeyRouter(runtime));
  app.use('/audit-logs', createAuditRouter(runtime));

  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}
