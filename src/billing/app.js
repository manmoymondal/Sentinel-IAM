import { randomUUID } from 'node:crypto';
import express from 'express';
import { jwtVerify } from 'jose';
import { z } from 'zod';
const chargeSchema = z.object({
  amount: z.number().finite().positive().max(1_000_000_000),
  currency: z.string().trim().toUpperCase().length(3).default('USD'),
  description: z.string().trim().max(200).optional(),
});
export function createBillingApp(options) {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '32kb' }));
  const issuer = options.issuer ?? 'sentinel-iam';
  const audience = options.audience ?? 'billing';
  const clockTolerance = options.clockToleranceSec ?? 0;
  const charges = [];
  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', service: 'billing' });
  });
  const verifyIdentity = async (req, res, next) => {
    const raw = req.headers['x-sentinel-identity'];
    const token = Array.isArray(raw) ? raw[0] : raw;
    if (!token) {
      res
        .status(401)
        .json({ error: 'missing_identity', message: 'Signed gateway identity is required' });
      return;
    }
    try {
      const { payload, protectedHeader } = await jwtVerify(token, options.jwks, {
        issuer,
        audience,
        algorithms: ['ES256'],
        clockTolerance,
      });
      if (
        protectedHeader.kid === undefined ||
        payload.token_use !== 'gateway_identity' ||
        typeof payload.sub !== 'string' ||
        typeof payload.org_id !== 'string' ||
        typeof payload.key_id !== 'string' ||
        typeof payload.key_prefix !== 'string' ||
        !Array.isArray(payload.scopes) ||
        !payload.scopes.every((scope) => typeof scope === 'string')
      ) {
        throw new Error('Malformed gateway identity');
      }
      req.billingIdentity = {
        keyId: payload.key_id,
        orgId: payload.org_id,
        keyPrefix: payload.key_prefix,
        resourceId: typeof payload.resource_id === 'string' ? payload.resource_id : null,
        scopes: payload.scopes,
      };
      const extraSentinelHeaders = Object.keys(req.headers).filter(
        (name) =>
          name.toLowerCase().startsWith('x-sentinel-') &&
          name.toLowerCase() !== 'x-sentinel-identity',
      );
      if (extraSentinelHeaders.length > 0) {
        res.status(400).json({
          error: 'unexpected_sentinel_headers',
          message: 'Only X-Sentinel-Identity is accepted from the gateway',
        });
        return;
      }
      next();
    } catch {
      res
        .status(401)
        .json({ error: 'invalid_identity', message: 'Signed gateway identity is invalid' });
    }
  };
  app.get('/charges', verifyIdentity, (req, res) => {
    const identity = req.billingIdentity;
    res.json({
      charges: charges.filter((charge) => charge.orgId === identity.orgId),
      identity: {
        orgId: identity.orgId,
        keyId: identity.keyId,
        keyPrefix: identity.keyPrefix,
        scopes: identity.scopes,
      },
    });
  });
  app.post('/charges', verifyIdentity, (req, res, next) => {
    try {
      const identity = req.billingIdentity;
      if (!identity.scopes.includes('billing:write')) {
        res
          .status(403)
          .json({ error: 'insufficient_scope', message: 'billing:write scope required' });
        return;
      }
      const body = chargeSchema.parse(req.body);
      const charge = {
        id: randomUUID(),
        orgId: identity.orgId,
        amount: body.amount,
        currency: body.currency,
        description: body.description ?? '',
        createdAt: new Date().toISOString(),
      };
      charges.push(charge);
      res.status(201).json({
        charge,
        identity: {
          orgId: identity.orgId,
          keyId: identity.keyId,
          keyPrefix: identity.keyPrefix,
          scopes: identity.scopes,
        },
      });
    } catch (err) {
      next(err);
    }
  });
  app.use((_req, res) => {
    res.status(404).json({ error: 'not_found', message: 'Route not found' });
  });
  app.use((err, _req, res, _next) => {
    if (err instanceof z.ZodError) {
      res.status(400).json({
        error: 'validation_error',
        issues: err.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
      });
      return;
    }
    const anyErr = err;
    if (
      anyErr?.type === 'entity.parse.failed' ||
      (err instanceof SyntaxError && anyErr?.status === 400)
    ) {
      res.status(400).json({ error: 'invalid_json', message: 'Request body is not valid JSON' });
      return;
    }
    if (anyErr?.type === 'entity.too.large' || anyErr?.status === 413) {
      res.status(413).json({ error: 'payload_too_large', message: 'Request body is too large' });
      return;
    }
    console.error('[billing] unhandled error:', err instanceof Error ? err.message : 'unknown');
    res.status(500).json({ error: 'internal_error', message: 'Internal server error' });
  });
  return app;
}
