import http from 'node:http';
import https from 'node:https';
import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { Runtime } from '../runtime.js';
import type { ApiKeyRow } from '../apikeys/service.js';
import { findApiKeyByToken } from '../apikeys/service.js';
import { appendAudit } from '../audit/chain.js';
import { signGatewayIdentity } from '../auth/tokens.js';
import { clientInfo } from '../auth/middleware.js';
import { checkSlidingWindow } from './rate-limit.js';
import { AppError } from '../util/errors.js';

const HOP_BY_HOP = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'trailers',
  'transfer-encoding',
  'upgrade',
]);

interface GatewayServiceRow {
  id: string;
  slug: string;
  name: string;
  base_url: string;
}

interface BlockedContext {
  status: number;
  error: string;
  message: string;
  reason: string;
  orgId?: string | null;
  apiKey?: ApiKeyRow | null;
  serviceSlug?: string | null;
  metadata?: Record<string, unknown>;
  headers?: Record<string, string>;
  pathname: string;
}

function extractApiKey(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token.startsWith('sk_')) return token;
  }
  const headerKey = req.headers['x-api-key'];
  if (typeof headerKey === 'string' && headerKey.trim().startsWith('sk_')) return headerKey.trim();
  return null;
}

function hasUnsafePathSegment(targetPath: string): boolean {
  const segments = targetPath.split('/');
  for (const segment of segments) {
    if (segment === '') continue;
    let decoded: string;
    try {
      decoded = decodeURIComponent(segment);
    } catch {
      return true;
    }
    if (decoded === '.' || decoded === '..' || decoded.includes('/') || decoded.includes('\\')) {
      return true;
    }
  }
  return false;
}

async function sendBlocked(runtime: Runtime, req: Request, res: Response, ctx: BlockedContext): Promise<void> {
  const info = clientInfo(req);
  try {
    await appendAudit(runtime.pool, {
      orgId: ctx.orgId ?? null,
      actorType: ctx.apiKey ? 'api_key' : 'anonymous',
      actorId: ctx.apiKey?.id ?? null,
      action: 'gateway.request_blocked',
      resourceType: 'gateway_service',
      resourceId: ctx.serviceSlug ?? null,
      metadata: {
        reason: ctx.reason,
        method: req.method,
        path: ctx.pathname.slice(0, 200),
        keyPrefix: ctx.apiKey?.key_prefix,
        ...ctx.metadata,
      },
      ...info,
    });
  } catch (err) {
    // The request is already denied; failing to write audit must not turn it into an allow.
    console.error(
      '[sentinel-iam] failed to record blocked gateway request:',
      err instanceof Error ? err.message : 'unknown',
    );
  }
  if (ctx.headers) {
    for (const [k, v] of Object.entries(ctx.headers)) res.setHeader(k, v);
  }
  res.status(ctx.status).json({ error: ctx.error, message: ctx.message });
}

function copyRequestHeaders(req: Request, target: URL, identityToken: string): http.OutgoingHttpHeaders {
  const headers: http.OutgoingHttpHeaders = {};
  for (const [rawKey, value] of Object.entries(req.headers)) {
    const key = rawKey.toLowerCase();
    if (
      key.startsWith('x-sentinel-') ||
      key.startsWith('x-forwarded-') ||
      key === 'forwarded' ||
      key === 'authorization' ||
      key === 'x-api-key' ||
      key === 'cookie' ||
      key === 'host' ||
      HOP_BY_HOP.has(key)
    ) {
      continue;
    }
    if (value !== undefined) headers[key] = value;
  }
  const host = target.host;
  headers.host = host;
  headers['x-sentinel-identity'] = identityToken;
  headers['x-forwarded-for'] = req.ip ?? '';
  headers['x-forwarded-proto'] = req.protocol;
  return headers;
}

export function createGatewayMiddleware(runtime: Runtime): RequestHandler {
  const { pool, redis, config } = runtime;

  return (req: Request, res: Response, next: NextFunction) => {
    void (async () => {
      const parsed = new URL(req.originalUrl, 'http://gateway.local');
      const pathname = parsed.pathname;
      const rest = pathname.startsWith('/gateway') ? pathname.slice('/gateway'.length) : pathname;
      const match = /^\/([A-Za-z0-9-]{1,64})(\/.*)?$/.exec(rest);
      if (!match) {
        throw new AppError(404, 'not_found', 'Route not found');
      }
      const serviceSlug = match[1]!;
      const targetPath = match[2] ?? '/';

      if (hasUnsafePathSegment(targetPath)) {
        await sendBlocked(runtime, req, res, {
          status: 400,
          error: 'invalid_path',
          message: 'Path contains an unsafe segment',
          reason: 'invalid_path',
          serviceSlug,
          pathname,
        });
        return;
      }

      const token = extractApiKey(req);
      if (!token) {
        await sendBlocked(runtime, req, res, {
          status: 401,
          error: 'missing_api_key',
          message: 'Provide an API key via Authorization: Bearer or X-API-Key',
          reason: 'missing_api_key',
          serviceSlug,
          pathname,
        });
        return;
      }

      const apiKey = await findApiKeyByToken(pool, token);
      if (!apiKey) {
        await sendBlocked(runtime, req, res, {
          status: 401,
          error: 'invalid_api_key',
          message: 'API key is invalid',
          reason: 'invalid_api_key',
          serviceSlug,
          pathname,
        });
        return;
      }
      if (apiKey.revoked_at !== null) {
        await sendBlocked(runtime, req, res, {
          status: 401,
          error: 'api_key_revoked',
          message: 'API key has been revoked',
          reason: 'api_key_revoked',
          orgId: apiKey.org_id,
          apiKey,
          serviceSlug,
          pathname,
        });
        return;
      }
      if (apiKey.expires_at !== null && new Date(apiKey.expires_at).getTime() <= Date.now()) {
        await sendBlocked(runtime, req, res, {
          status: 401,
          error: 'api_key_expired',
          message: 'API key has expired',
          reason: 'api_key_expired',
          orgId: apiKey.org_id,
          apiKey,
          serviceSlug,
          pathname,
        });
        return;
      }

      const serviceResult = await pool.query<GatewayServiceRow>(
        'SELECT * FROM gateway_services WHERE slug = $1',
        [serviceSlug],
      );
      const service = serviceResult.rows[0];
      if (!service) {
        await sendBlocked(runtime, req, res, {
          status: 404,
          error: 'service_not_found',
          message: 'Service is not registered with the gateway',
          reason: 'service_not_found',
          orgId: apiKey.org_id,
          apiKey,
          serviceSlug,
          pathname,
        });
        return;
      }

      const requiredScope = `${service.slug}:${req.method === 'GET' || req.method === 'HEAD' ? 'read' : 'write'}`;
      if (!apiKey.scopes.includes(requiredScope)) {
        await sendBlocked(runtime, req, res, {
          status: 403,
          error: 'insufficient_scope',
          message: `API key is missing required scope ${requiredScope}`,
          reason: 'insufficient_scope',
          orgId: apiKey.org_id,
          apiKey,
          serviceSlug: service.slug,
          pathname,
          metadata: { requiredScope },
        });
        return;
      }

      let base: URL;
      try {
        base = new URL(service.base_url);
        if (base.protocol !== 'http:' && base.protocol !== 'https:') throw new Error('bad protocol');
        if (base.username || base.password) throw new Error('credentials not allowed');
      } catch {
        await sendBlocked(runtime, req, res, {
          status: 502,
          error: 'bad_gateway',
          message: 'Registered service has an invalid upstream URL',
          reason: 'invalid_service_url',
          orgId: apiKey.org_id,
          apiKey,
          serviceSlug: service.slug,
          pathname,
        });
        return;
      }

      const basePath = base.pathname.replace(/\/+$/, '');
      const combinedPath = `${basePath}${targetPath.startsWith('/') ? targetPath : `/${targetPath}`}`;
      const target = new URL(`${base.origin}${combinedPath}${parsed.search}`);
      if (target.origin !== base.origin) {
        await sendBlocked(runtime, req, res, {
          status: 502,
          error: 'bad_gateway',
          message: 'Registered service URL escaped its origin',
          reason: 'invalid_service_url',
          orgId: apiKey.org_id,
          apiKey,
          serviceSlug: service.slug,
          pathname,
        });
        return;
      }

      const limit = await checkSlidingWindow(redis, `gateway:rate:${apiKey.id}`, {
        windowMs: config.gatewayRateLimitWindowMs,
        limit: config.gatewayRateLimitMax,
      });
      if (!limit.allowed) {
        await sendBlocked(runtime, req, res, {
          status: 429,
          error: 'rate_limited',
          message: 'Too many requests; slow down and retry later',
          reason: 'rate_limited',
          orgId: apiKey.org_id,
          apiKey,
          serviceSlug: service.slug,
          pathname,
          metadata: {
            limit: config.gatewayRateLimitMax,
            windowMs: config.gatewayRateLimitWindowMs,
            retryAfterSec: limit.retryAfterSec,
          },
          headers: { 'Retry-After': String(limit.retryAfterSec) },
        });
        return;
      }

      const identity = await signGatewayIdentity(runtime.signing, config, {
        apiKeyId: apiKey.id,
        orgId: apiKey.org_id,
        keyPrefix: apiKey.key_prefix,
        resourceId: apiKey.resource_id,
        scopes: apiKey.scopes,
        service: service.slug,
      });

      const headers = copyRequestHeaders(req, target, identity);
      const transport = target.protocol === 'https:' ? https : http;

      await pool.query('UPDATE api_keys SET last_used_at = now() WHERE id = $1', [apiKey.id]);

      const proxyReq = transport.request(
        {
          protocol: target.protocol,
          hostname: target.hostname,
          port: target.port,
          method: req.method,
          path: `${target.pathname}${target.search}`,
          headers,
        },
        (proxyRes) => {
          res.status(proxyRes.statusCode ?? 502);
          for (const [key, value] of Object.entries(proxyRes.headers)) {
            const lower = key.toLowerCase();
            if (lower === 'connection' || lower === 'transfer-encoding' || lower === 'keep-alive') continue;
            if (value !== undefined) res.setHeader(key, value);
          }
          proxyRes.pipe(res);
          proxyRes.on('error', () => res.destroy());
        },
      );

      proxyReq.setTimeout(10_000, () => {
        proxyReq.destroy(new Error('Upstream request timed out'));
      });

      proxyReq.on('error', (err) => {
        if (!res.headersSent) {
          void sendBlocked(runtime, req, res, {
            status: 502,
            error: 'bad_gateway',
            message: 'Upstream service is unavailable',
            reason: 'upstream_error',
            orgId: apiKey.org_id,
            apiKey,
            serviceSlug: service.slug,
            pathname,
            metadata: { error: err.message.slice(0, 120) },
          });
        } else {
          res.destroy();
        }
      });

      req.on('aborted', () => proxyReq.destroy());
      req.pipe(proxyReq);
    })().catch(next);
  };
}
