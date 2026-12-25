import { Router, type Request, type Response } from 'express';
import type { Runtime } from '../runtime.js';
import { AppError } from '../util/errors.js';
import { requireAuth, clientInfo } from '../auth/middleware.js';
import { hasPermission, userHasAnyRole } from '../authz/service.js';
import { rolesWithPermission, type Permission } from '../authz/permissions.js';
import { appendAudit } from './chain.js';
import { createCheckpoint } from './checkpoint.js';
import { verifyAuditChain } from './verify.js';

async function authorizeGlobalOrOrg(
  runtime: Runtime,
  userId: string,
  permission: Permission,
  orgId: string | undefined,
): Promise<string | null> {
  if (orgId !== undefined) {
    const allowed = await hasPermission(runtime.pool, userId, orgId, orgId, permission);
    if (!allowed) throw new AppError(403, 'forbidden', 'You do not have permission to perform this action');
    return orgId;
  }
  const allowed = await userHasAnyRole(runtime.pool, userId, rolesWithPermission(permission));
  if (!allowed) throw new AppError(403, 'forbidden', 'You do not have permission to perform this action');
  return null;
}

function queryOrgId(req: Request): string | undefined {
  const raw = req.query.orgId;
  return typeof raw === 'string' && raw.length > 0 ? raw : undefined;
}

export function createAuditRouter(runtime: Runtime): Router {
  const router = Router();
  const auth = requireAuth(runtime);

  // Admins and auditors only (any role carrying audit:verify on the org, or any org).
  router.get('/verify', auth, async (req: Request, res: Response) => {
    const orgId = queryOrgId(req);
    await authorizeGlobalOrOrg(runtime, req.auth!.userId, 'audit:verify', orgId);
    const result = await verifyAuditChain(runtime.pool, runtime.signing, runtime.config.checkpointDir);
    res.json(result);
  });

  // Owners and admins only.
  router.post('/checkpoint', auth, async (req: Request, res: Response) => {
    const orgId = queryOrgId(req);
    await authorizeGlobalOrOrg(runtime, req.auth!.userId, 'audit:checkpoint', orgId);
    const checkpoint = await createCheckpoint({
      pool: runtime.pool,
      config: runtime.config,
      signing: runtime.signing,
    });
    const info = clientInfo(req);
    await appendAudit(runtime.pool, {
      orgId: orgId ?? null,
      actorType: 'user',
      actorId: req.auth!.userId,
      action: 'audit.checkpoint_created',
      resourceType: 'audit_checkpoint',
      resourceId: String(checkpoint.seq),
      metadata: { seq: checkpoint.seq, hash: checkpoint.hash },
      ...info,
    });
    res.status(201).json({ checkpoint });
  });

  return router;
}
