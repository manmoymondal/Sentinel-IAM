import type { NextFunction, Request, RequestHandler, Response } from 'express';
import type { Runtime } from '../runtime.js';
import type { Queryable } from '../db.js';
import { AppError } from '../util/errors.js';
import { isRole, roleHasPermission, rolesWithPermission, type Permission, type Role } from './permissions.js';

export type ResourceType = 'organization' | 'environment' | 'project';

export interface ResourceRow {
  id: string;
  org_id: string;
  parent_id: string | null;
  type: ResourceType;
  name: string;
  slug: string;
  is_production: boolean;
  created_at: Date;
  updated_at: Date;
}

/**
 * WITH RECURSIVE permission query.
 *
 * Walks from the requested resource up through parent_id to the organization root,
 * then collects every role the user holds on the resource or any ancestor within
 * the same organization. Composite (org_id, id) joins keep tenants isolated.
 */
export async function getUserRolesForResource(
  db: Queryable,
  userId: string,
  orgId: string,
  resourceId: string,
): Promise<Role[]> {
  const result = await db.query<{ role: string }>(
    `WITH RECURSIVE ancestors AS (
       SELECT id, parent_id, org_id, type, is_production, 0 AS depth
       FROM resources
       WHERE id = $2 AND org_id = $1
       UNION ALL
       SELECT r.id, r.parent_id, r.org_id, r.type, r.is_production, a.depth + 1
       FROM resources r
       JOIN ancestors a ON r.id = a.parent_id AND r.org_id = a.org_id
     )
     SELECT DISTINCT ra.role
     FROM ancestors a
     JOIN role_assignments ra
       ON ra.resource_id = a.id AND ra.org_id = a.org_id
     JOIN members m
       ON m.id = ra.member_id AND m.org_id = ra.org_id
     WHERE m.user_id = $3`,
    [orgId, resourceId, userId],
  );
  return result.rows.map((row) => row.role).filter(isRole);
}

export async function hasPermission(
  db: Queryable,
  userId: string,
  orgId: string,
  resourceId: string,
  permission: Permission,
): Promise<boolean> {
  const roles = await getUserRolesForResource(db, userId, orgId, resourceId);
  return roles.some((role) => roleHasPermission(role, permission));
}

export async function assertPermission(
  db: Queryable,
  userId: string,
  orgId: string,
  resourceId: string,
  permission: Permission,
): Promise<void> {
  const allowed = await hasPermission(db, userId, orgId, resourceId, permission);
  if (!allowed) {
    throw new AppError(403, 'forbidden', 'You do not have permission to perform this action');
  }
}

export async function isOrgMember(db: Queryable, orgId: string, userId: string): Promise<boolean> {
  const result = await db.query('SELECT 1 FROM members WHERE org_id = $1 AND user_id = $2', [orgId, userId]);
  return (result.rowCount ?? 0) > 0;
}

export async function getResourceById(db: Queryable, resourceId: string): Promise<ResourceRow | undefined> {
  const result = await db.query<ResourceRow>('SELECT * FROM resources WHERE id = $1', [resourceId]);
  return result.rows[0];
}

export async function userHasAnyRole(
  db: Queryable,
  userId: string,
  roles: readonly Role[],
): Promise<boolean> {
  const result = await db.query(
    `SELECT 1
     FROM role_assignments ra
     JOIN members m ON m.id = ra.member_id AND m.org_id = ra.org_id
     WHERE m.user_id = $1 AND ra.role = ANY($2::text[])
     LIMIT 1`,
    [userId, roles],
  );
  return (result.rowCount ?? 0) > 0;
}

/**
 * Deny-by-default permission middleware. The resolver returns the resource id to check
 * (or null to deny). Missing/unresolvable targets are denied unless the route explicitly
 * returns a not-found error.
 */
export function requirePermission(
  runtime: Runtime,
  permission: Permission,
  resolveResourceId: (req: Request) => string | null | Promise<string | null>,
  options?: { allowMissingResourceAsNotFound?: boolean },
): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    void (async () => {
      const auth = req.auth;
      if (!auth) throw new AppError(401, 'missing_token', 'Authentication required');
      const resourceId = await resolveResourceId(req);
      if (!resourceId) {
        throw new AppError(403, 'forbidden', 'You do not have permission to perform this action');
      }
      const resource = await getResourceById(runtime.pool, resourceId);
      if (!resource) {
        if (options?.allowMissingResourceAsNotFound) {
          throw new AppError(404, 'resource_not_found', 'Resource not found');
        }
        throw new AppError(403, 'forbidden', 'You do not have permission to perform this action');
      }
      const allowed = await hasPermission(
        runtime.pool,
        auth.userId,
        resource.org_id,
        resource.id,
        permission,
      );
      if (!allowed) {
        throw new AppError(403, 'forbidden', 'You do not have permission to perform this action');
      }
      res.locals.resource = resource;
      next();
    })().catch(next);
  };
}

/** Permission check against the organization root resource (organization id === root resource id). */
export function requireOrgPermission(runtime: Runtime, permission: Permission): RequestHandler {
  return requirePermission(runtime, permission, (req) => String(req.params.orgId ?? ''));
}

/** Any member of the organization (used for filtered listings that apply per-resource checks). */
export function requireOrgMember(runtime: Runtime): RequestHandler {
  return (req: Request, _res: Response, next: NextFunction) => {
    void (async () => {
      const auth = req.auth;
      if (!auth) throw new AppError(401, 'missing_token', 'Authentication required');
      const orgId = String(req.params.orgId ?? '');
      const member = await isOrgMember(runtime.pool, orgId, auth.userId);
      if (!member) {
        throw new AppError(403, 'forbidden', 'You are not a member of this organization');
      }
      next();
    })().catch(next);
  };
}

export { rolesWithPermission };
