import { randomUUID } from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import type { Runtime } from '../runtime.js';
import { withTransaction } from '../db.js';
import { AppError } from '../util/errors.js';
import { appendAudit } from '../audit/chain.js';
import { clientInfo, requireAuth } from '../auth/middleware.js';
import { assertPermission, getResourceById, requireOrgPermission, requirePermission, type ResourceRow } from '../authz/service.js';
import { apiKeyJson, generateApiKey, insertApiKey, type ApiKeyRow } from './service.js';

const scopeSchema = z
  .string()
  .trim()
  .regex(/^[a-z][a-z0-9-]{0,31}:(read|write)$/, 'Scopes look like service:read or service:write');

const createApiKeySchema = z.object({
  name: z.string().trim().min(1).max(100),
  scopes: z.array(scopeSchema).min(1).max(10),
  expiresAt: z
    .string()
    .refine((value) => !Number.isNaN(Date.parse(value)), 'expiresAt must be an ISO-8601 timestamp')
    .optional(),
  resourceId: z.string().uuid().optional(),
});

export function createApiKeyRouter(runtime: Runtime): Router {
  const router = Router();
  const { pool } = runtime;
  const auth = requireAuth(runtime);

  router.post(
    '/organizations/:orgId/api-keys',
    auth,
    requirePermission(
      runtime,
      'apikey:create',
      (req) => {
        const bodyResource = (req.body as { resourceId?: unknown } | undefined)?.resourceId;
        if (typeof bodyResource === 'string' && bodyResource.length > 0) return bodyResource;
        return String(req.params.orgId ?? '');
      },
      { allowMissingResourceAsNotFound: true },
    ),
    async (req: Request, res: Response) => {
      const orgId = String(req.params.orgId);
      const resource = res.locals.resource as ResourceRow;
      if (resource.org_id !== orgId) {
        throw new AppError(400, 'invalid_resource', 'Resource does not belong to this organization');
      }
      const body = createApiKeySchema.parse(req.body);
      const scopes = Array.from(new Set(body.scopes));
      const expiresAt = body.expiresAt ? new Date(body.expiresAt) : null;
      if (expiresAt && expiresAt.getTime() <= Date.now()) {
        throw new AppError(400, 'invalid_expiry', 'expiresAt must be in the future');
      }

      const generated = generateApiKey();
      const id = randomUUID();
      const info = clientInfo(req);
      const created = await withTransaction(pool, async (client) => {
        const row = await insertApiKey(client, {
          id,
          orgId,
          resourceId: resource.id,
          name: body.name,
          keyPrefix: generated.keyPrefix,
          keyHash: generated.keyHash,
          scopes,
          createdBy: req.auth!.userId,
          expiresAt,
        });
        await appendAudit(
          pool,
          {
            orgId,
            actorType: 'user',
            actorId: req.auth!.userId,
            action: 'apikey.created',
            resourceType: 'api_key',
            resourceId: id,
            metadata: {
              name: body.name,
              keyPrefix: generated.keyPrefix,
              scopes,
              expiresAt: expiresAt ? expiresAt.toISOString() : null,
              resourceId: resource.id,
            },
            ...info,
          },
          client,
        );
        return row;
      });

      res.status(201).json({
        apiKey: apiKeyJson(created),
        key: generated.fullKey,
        notice: 'Store this key now. It is shown only once and never stored in plaintext.',
      });
    },
  );

  router.get(
    '/organizations/:orgId/api-keys',
    auth,
    requireOrgPermission(runtime, 'apikey:read'),
    async (req: Request, res: Response) => {
      const orgId = String(req.params.orgId);
      const result = await pool.query<ApiKeyRow>(
        'SELECT * FROM api_keys WHERE org_id = $1 ORDER BY created_at DESC',
        [orgId],
      );
      res.json({ apiKeys: result.rows.map(apiKeyJson) });
    },
  );

  router.delete('/organizations/:orgId/api-keys/:keyId', auth, async (req: Request, res: Response) => {
    const orgId = String(req.params.orgId);
    const keyId = String(req.params.keyId);
    const userId = req.auth!.userId;
    const info = clientInfo(req);

    const keyResult = await pool.query<ApiKeyRow>(
      'SELECT * FROM api_keys WHERE id = $1 AND org_id = $2',
      [keyId, orgId],
    );
    const key = keyResult.rows[0];
    if (!key) throw new AppError(404, 'api_key_not_found', 'API key not found');

    const checkResourceId = key.resource_id ?? orgId;
    const resource = await getResourceById(pool, checkResourceId);
    if (!resource || resource.org_id !== orgId) {
      throw new AppError(403, 'forbidden', 'You do not have permission to perform this action');
    }
    await assertPermission(pool, userId, orgId, resource.id, 'apikey:revoke');

    const revoked = await withTransaction(pool, async (client) => {
      const result = await client.query<ApiKeyRow>(
        `UPDATE api_keys
         SET revoked_at = COALESCE(revoked_at, now())
         WHERE id = $1 AND org_id = $2
         RETURNING *`,
        [keyId, orgId],
      );
      const row = result.rows[0]!;
      await appendAudit(
        pool,
        {
          orgId,
          actorType: 'user',
          actorId: userId,
          action: 'apikey.revoked',
          resourceType: 'api_key',
          resourceId: keyId,
          metadata: { name: key.name, keyPrefix: key.key_prefix },
          ...info,
        },
        client,
      );
      return row;
    });

    res.json({ revoked: true, apiKey: apiKeyJson(revoked) });
  });

  return router;
}
