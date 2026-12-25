import { randomUUID } from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import type { Runtime } from '../runtime.js';
import { isPgError, withTransaction } from '../db.js';
import { AppError } from '../util/errors.js';
import { normalizeEmail } from '../util/crypto.js';
import { appendAudit, mapAuditRow, type AuditRow } from '../audit/chain.js';
import { clientInfo, enforceStepUp, requireAuth } from '../auth/middleware.js';
import { ROLES } from './permissions.js';
import {
  assertPermission,
  getResourceById,
  hasPermission,
  requireOrgMember,
  requireOrgPermission,
  requirePermission,
  type ResourceRow,
} from './service.js';

const slugSchema = z
  .string()
  .trim()
  .toLowerCase()
  .min(1)
  .max(63)
  .regex(/^[a-z0-9][a-z0-9-]*$/, 'Slug may contain lowercase letters, numbers and dashes');

const createOrgSchema = z.object({
  name: z.string().trim().min(1).max(120),
  slug: slugSchema.optional(),
});

const updateOrgSchema = z
  .object({
    name: z.string().trim().min(1).max(120).optional(),
    slug: slugSchema.optional(),
  })
  .refine((value) => value.name !== undefined || value.slug !== undefined, {
    message: 'Provide a name or slug',
  });

const createEnvironmentSchema = z.object({
  name: z.string().trim().min(1).max(120),
  slug: slugSchema.optional(),
  isProduction: z.boolean().optional(),
});

const createProjectSchema = z.object({
  name: z.string().trim().min(1).max(120),
  slug: slugSchema.optional(),
});

const updateResourceSchema = z
  .object({
    name: z.string().trim().min(1).max(120).optional(),
    slug: slugSchema.optional(),
  })
  .refine((value) => value.name !== undefined || value.slug !== undefined, {
    message: 'Provide a name or slug',
  });

const addMemberSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  role: z.enum(ROLES).optional(),
  resourceId: z.string().uuid().optional(),
});

const roleAssignmentSchema = z
  .object({
    userId: z.string().uuid().optional(),
    email: z.string().trim().toLowerCase().email().max(254).optional(),
    role: z.enum(ROLES),
    resourceId: z.string().uuid().optional(),
  })
  .refine((value) => value.userId !== undefined || value.email !== undefined, {
    message: 'Provide userId or email',
  });

function slugify(name: string): string {
  const base = name
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
  return base.length > 0 ? base : 'item';
}

function resourceJson(row: ResourceRow) {
  return {
    id: row.id,
    orgId: row.org_id,
    parentId: row.parent_id,
    type: row.type,
    name: row.name,
    slug: row.slug,
    isProduction: row.is_production,
    createdAt: new Date(row.created_at).toISOString(),
    updatedAt: new Date(row.updated_at).toISOString(),
  };
}

function rethrowSlugConflict(err: unknown): never {
  if (isPgError(err, '23505')) {
    throw new AppError(409, 'slug_taken', 'A resource with this slug already exists at this level');
  }
  throw err;
}

export function createAuthzRouter(runtime: Runtime): Router {
  const router = Router();
  const { pool } = runtime;
  const auth = requireAuth(runtime);

  // ------------------------------------------------------------ organizations
  router.post('/organizations', auth, async (req: Request, res: Response) => {
    const body = createOrgSchema.parse(req.body);
    const userId = req.auth!.userId;
    const orgId = randomUUID();
    const slug = body.slug ?? slugify(body.name);
    const info = clientInfo(req);

    try {
      const org = await withTransaction(pool, async (client) => {
        const orgResult = await client.query<{
          id: string;
          name: string;
          slug: string;
          created_at: Date;
        }>(
          `INSERT INTO organizations (id, name, slug, created_by)
           VALUES ($1, $2, $3, $4)
           RETURNING id, name, slug, created_at`,
          [orgId, body.name, slug, userId],
        );
        await client.query(
          `INSERT INTO resources (id, org_id, parent_id, type, name, slug, is_production)
           VALUES ($1, $1, NULL, 'organization', $2, $3, FALSE)`,
          [orgId, body.name, slug],
        );
        const memberId = randomUUID();
        await client.query(
          'INSERT INTO members (id, org_id, user_id) VALUES ($1, $2, $3)',
          [memberId, orgId, userId],
        );
        await client.query(
          `INSERT INTO role_assignments (org_id, member_id, resource_id, role, created_by)
           VALUES ($1, $2, $1, 'owner', $3)`,
          [orgId, memberId, userId],
        );
        await appendAudit(
          pool,
          {
            orgId,
            actorType: 'user',
            actorId: userId,
            action: 'organization.created',
            resourceType: 'organization',
            resourceId: orgId,
            metadata: { name: body.name, slug, ownerRoleAssigned: true },
            ...info,
          },
          client,
        );
        return orgResult.rows[0]!;
      });

      res.status(201).json({
        organization: {
          id: org.id,
          name: org.name,
          slug: org.slug,
          resourceId: org.id,
          createdAt: new Date(org.created_at).toISOString(),
        },
      });
    } catch (err) {
      rethrowSlugConflict(err);
    }
  });

  router.get('/organizations', auth, async (req: Request, res: Response) => {
    const userId = req.auth!.userId;
    const result = await pool.query<{ id: string; name: string; slug: string; created_at: Date }>(
      `SELECT o.id, o.name, o.slug, o.created_at
       FROM organizations o
       JOIN members m ON m.org_id = o.id
       WHERE m.user_id = $1
       ORDER BY o.created_at ASC`,
      [userId],
    );
    res.json({
      organizations: result.rows.map((row) => ({
        id: row.id,
        name: row.name,
        slug: row.slug,
        resourceId: row.id,
        createdAt: new Date(row.created_at).toISOString(),
      })),
    });
  });

  router.get('/organizations/:orgId', auth, requireOrgPermission(runtime, 'org:read'), async (req: Request, res: Response) => {
    const orgId = String(req.params.orgId);
    const result = await pool.query<{
      id: string;
      name: string;
      slug: string;
      created_at: Date;
      updated_at: Date;
    }>('SELECT id, name, slug, created_at, updated_at FROM organizations WHERE id = $1', [orgId]);
    const org = result.rows[0];
    if (!org) throw new AppError(404, 'organization_not_found', 'Organization not found');
    res.json({
      organization: {
        id: org.id,
        name: org.name,
        slug: org.slug,
        resourceId: org.id,
        createdAt: new Date(org.created_at).toISOString(),
        updatedAt: new Date(org.updated_at).toISOString(),
      },
    });
  });

  router.patch('/organizations/:orgId', auth, requireOrgPermission(runtime, 'org:update'), async (req: Request, res: Response) => {
    const orgId = String(req.params.orgId);
    const body = updateOrgSchema.parse(req.body);
    const info = clientInfo(req);
    try {
      const updated = await withTransaction(pool, async (client) => {
        const current = await client.query<{ name: string; slug: string }>(
          'SELECT name, slug FROM organizations WHERE id = $1 FOR UPDATE',
          [orgId],
        );
        const prev = current.rows[0];
        if (!prev) throw new AppError(404, 'organization_not_found', 'Organization not found');
        const name = body.name ?? prev.name;
        const slug = body.slug ?? prev.slug;
        await client.query(
          'UPDATE organizations SET name = $1, slug = $2, updated_at = now() WHERE id = $3',
          [name, slug, orgId],
        );
        await client.query(
          'UPDATE resources SET name = $1, slug = $2, updated_at = now() WHERE id = $3 AND org_id = $3',
          [name, slug, orgId],
        );
        await appendAudit(
          pool,
          {
            orgId,
            actorType: 'user',
            actorId: req.auth!.userId,
            action: 'organization.updated',
            resourceType: 'organization',
            resourceId: orgId,
            metadata: {
              changes: {
                ...(body.name !== undefined && body.name !== prev.name ? { name: body.name } : {}),
                ...(body.slug !== undefined && body.slug !== prev.slug ? { slug: body.slug } : {}),
              },
            },
            ...info,
          },
          client,
        );
        return { id: orgId, name, slug };
      });
      res.json({ organization: { ...updated, resourceId: orgId } });
    } catch (err) {
      rethrowSlugConflict(err);
    }
  });

  // ------------------------------------------------------------ resource tree
  router.post(
    '/organizations/:orgId/environments',
    auth,
    requireOrgPermission(runtime, 'resource:create'),
    async (req: Request, res: Response) => {
      const orgResource = res.locals.resource as ResourceRow;
      if (orgResource.type !== 'organization') {
        throw new AppError(400, 'invalid_parent', 'Environments must be created under an organization');
      }
      const body = createEnvironmentSchema.parse(req.body);
      const slug = body.slug ?? slugify(body.name);
      const envId = randomUUID();
      const info = clientInfo(req);
      try {
        const created = await withTransaction(pool, async (client) => {
          const result = await client.query<ResourceRow>(
            `INSERT INTO resources (id, org_id, parent_id, type, name, slug, is_production)
             VALUES ($1, $2, $3, 'environment', $4, $5, $6)
             RETURNING *`,
            [envId, orgResource.org_id, orgResource.id, body.name, slug, body.isProduction ?? false],
          );
          const row = result.rows[0]!;
          await appendAudit(
            pool,
            {
              orgId: orgResource.org_id,
              actorType: 'user',
              actorId: req.auth!.userId,
              action: 'environment.created',
              resourceType: 'environment',
              resourceId: envId,
              metadata: { name: body.name, slug, isProduction: row.is_production, parentId: orgResource.id },
              ...info,
            },
            client,
          );
          return row;
        });
        res.status(201).json({ resource: resourceJson(created) });
      } catch (err) {
        rethrowSlugConflict(err);
      }
    },
  );

  router.post(
    '/environments/:environmentId/projects',
    auth,
    requirePermission(runtime, 'resource:create', (req) => String(req.params.environmentId ?? ''), {
      allowMissingResourceAsNotFound: true,
    }),
    async (req: Request, res: Response) => {
      const env = res.locals.resource as ResourceRow;
      if (env.type !== 'environment') {
        throw new AppError(400, 'invalid_parent', 'Projects must be created under an environment');
      }
      const body = createProjectSchema.parse(req.body);
      const slug = body.slug ?? slugify(body.name);
      const projectId = randomUUID();
      const info = clientInfo(req);
      try {
        const created = await withTransaction(pool, async (client) => {
          const result = await client.query<ResourceRow>(
            `INSERT INTO resources (id, org_id, parent_id, type, name, slug, is_production)
             VALUES ($1, $2, $3, 'project', $4, $5, $6)
             RETURNING *`,
            [projectId, env.org_id, env.id, body.name, slug, env.is_production],
          );
          const row = result.rows[0]!;
          await appendAudit(
            pool,
            {
              orgId: env.org_id,
              actorType: 'user',
              actorId: req.auth!.userId,
              action: 'project.created',
              resourceType: 'project',
              resourceId: projectId,
              metadata: {
                name: body.name,
                slug,
                environmentId: env.id,
                isProduction: row.is_production,
              },
              ...info,
            },
            client,
          );
          return row;
        });
        res.status(201).json({ resource: resourceJson(created) });
      } catch (err) {
        rethrowSlugConflict(err);
      }
    },
  );

  router.get(
    '/organizations/:orgId/resources',
    auth,
    requireOrgMember(runtime),
    async (req: Request, res: Response) => {
      const orgId = String(req.params.orgId);
      const userId = req.auth!.userId;
      const result = await pool.query<ResourceRow>(
        'SELECT * FROM resources WHERE org_id = $1 ORDER BY CASE type WHEN \'organization\' THEN 0 WHEN \'environment\' THEN 1 ELSE 2 END, name',
        [orgId],
      );
      const visible: ResourceRow[] = [];
      for (const row of result.rows) {
        if (await hasPermission(pool, userId, orgId, row.id, 'resource:read')) visible.push(row);
      }
      res.json({ resources: visible.map(resourceJson) });
    },
  );

  router.patch(
    '/resources/:resourceId',
    auth,
    requirePermission(runtime, 'resource:update', (req) => String(req.params.resourceId ?? ''), {
      allowMissingResourceAsNotFound: true,
    }),
    async (req: Request, res: Response) => {
      const resource = res.locals.resource as ResourceRow;
      const body = updateResourceSchema.parse(req.body);
      const name = body.name ?? resource.name;
      const slug = body.slug ?? resource.slug;
      const info = clientInfo(req);
      try {
        const updated = await withTransaction(pool, async (client) => {
          const result = await client.query<ResourceRow>(
            `UPDATE resources
             SET name = $1, slug = $2, updated_at = now()
             WHERE id = $3
             RETURNING *`,
            [name, slug, resource.id],
          );
          if (resource.type === 'organization') {
            await client.query(
              'UPDATE organizations SET name = $1, slug = $2, updated_at = now() WHERE id = $3',
              [name, slug, resource.org_id],
            );
          }
          await appendAudit(
            pool,
            {
              orgId: resource.org_id,
              actorType: 'user',
              actorId: req.auth!.userId,
              action: 'resource.updated',
              resourceType: resource.type,
              resourceId: resource.id,
              metadata: {
                changes: {
                  ...(name !== resource.name ? { name } : {}),
                  ...(slug !== resource.slug ? { slug } : {}),
                },
              },
              ...info,
            },
            client,
          );
          return result.rows[0]!;
        });
        res.json({ resource: resourceJson(updated) });
      } catch (err) {
        rethrowSlugConflict(err);
      }
    },
  );

  router.delete(
    '/resources/:resourceId',
    auth,
    requirePermission(runtime, 'resource:delete', (req) => String(req.params.resourceId ?? ''), {
      allowMissingResourceAsNotFound: true,
    }),
    async (req: Request, res: Response) => {
      const resource = res.locals.resource as ResourceRow;
      if (resource.type === 'organization') {
        throw new AppError(400, 'cannot_delete_organization', 'Organizations cannot be deleted through this route');
      }
      if (resource.is_production || (resource.type === 'project' && resource.is_production)) {
        enforceStepUp(runtime, req);
      }
      const info = clientInfo(req);
      await withTransaction(pool, async (client) => {
        await client.query('DELETE FROM resources WHERE id = $1 AND org_id = $2', [
          resource.id,
          resource.org_id,
        ]);
        await appendAudit(
          pool,
          {
            orgId: resource.org_id,
            actorType: 'user',
            actorId: req.auth!.userId,
            action: resource.is_production ? 'resource.deleted_production' : 'resource.deleted',
            resourceType: resource.type,
            resourceId: resource.id,
            metadata: {
              name: resource.name,
              slug: resource.slug,
              isProduction: resource.is_production,
              parentId: resource.parent_id,
            },
            ...info,
          },
          client,
        );
      });
      res.json({ deleted: true, id: resource.id });
    },
  );

  // ------------------------------------------------------------------ members
  router.get(
    '/organizations/:orgId/members',
    auth,
    requireOrgPermission(runtime, 'member:read'),
    async (req: Request, res: Response) => {
      const orgId = String(req.params.orgId);
      const result = await pool.query<{
        id: string;
        user_id: string;
        email: string;
        display_name: string | null;
        created_at: Date;
      }>(
        `SELECT m.id, m.user_id, u.email, u.display_name, m.created_at
         FROM members m
         JOIN users u ON u.id = m.user_id
         WHERE m.org_id = $1
         ORDER BY m.created_at ASC`,
        [orgId],
      );
      res.json({
        members: result.rows.map((row) => ({
          id: row.id,
          userId: row.user_id,
          email: row.email,
          displayName: row.display_name,
          createdAt: new Date(row.created_at).toISOString(),
        })),
      });
    },
  );

  router.post(
    '/organizations/:orgId/members',
    auth,
    requireOrgPermission(runtime, 'member:manage'),
    async (req: Request, res: Response) => {
      const orgId = String(req.params.orgId);
      const callerId = req.auth!.userId;
      const body = addMemberSchema.parse(req.body);
      const info = clientInfo(req);

      const targetUserResult = await pool.query<{ id: string; email: string; display_name: string | null }>(
        'SELECT id, email, display_name FROM users WHERE lower(email) = lower($1)',
        [normalizeEmail(body.email)],
      );
      const targetUser = targetUserResult.rows[0];
      if (!targetUser) throw new AppError(404, 'user_not_found', 'No account exists for that email');

      const targetResourceId = body.resourceId ?? orgId;
      const targetResource = await getResourceById(pool, targetResourceId);
      if (!targetResource || targetResource.org_id !== orgId) {
        throw new AppError(400, 'invalid_resource', 'Resource does not belong to this organization');
      }
      if (body.role) {
        await assertPermission(pool, callerId, orgId, targetResourceId, 'role:manage');
      }

      const result = await withTransaction(pool, async (client) => {
        let member: { id: string; created_at: Date } | undefined;
        let created = false;
        const existing = await client.query<{ id: string; created_at: Date }>(
          'SELECT id, created_at FROM members WHERE org_id = $1 AND user_id = $2 FOR UPDATE',
          [orgId, targetUser.id],
        );
        if (existing.rows[0]) {
          member = existing.rows[0];
        } else {
          const inserted = await client.query<{ id: string; created_at: Date }>(
            'INSERT INTO members (id, org_id, user_id) VALUES ($1, $2, $3) RETURNING id, created_at',
            [randomUUID(), orgId, targetUser.id],
          );
          member = inserted.rows[0]!;
          created = true;
          await appendAudit(
            pool,
            {
              orgId,
              actorType: 'user',
              actorId: callerId,
              action: 'member.added',
              resourceType: 'member',
              resourceId: member.id,
              metadata: { userId: targetUser.id, email: targetUser.email },
              ...info,
            },
            client,
          );
        }

        let roleAssignmentId: string | undefined;
        if (body.role) {
          const ra = await client.query<{ id: string; created_at: Date }>(
            `INSERT INTO role_assignments (org_id, member_id, resource_id, role, created_by)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (org_id, member_id, resource_id, role) DO NOTHING
             RETURNING id, created_at`,
            [orgId, member.id, targetResourceId, body.role, callerId],
          );
          const assignment = ra.rows[0];
          if (assignment) {
            roleAssignmentId = assignment.id;
            await appendAudit(
              pool,
              {
                orgId,
                actorType: 'user',
                actorId: callerId,
                action: 'role.assigned',
                resourceType: 'role_assignment',
                resourceId: assignment.id,
                metadata: {
                  memberId: member.id,
                  userId: targetUser.id,
                  role: body.role,
                  resourceId: targetResourceId,
                },
                ...info,
              },
              client,
            );
          }
        }

        return { member: member!, created, roleAssignmentId };
      });

      res.status(result.created ? 201 : 200).json({
        member: {
          id: result.member.id,
          userId: targetUser.id,
          email: targetUser.email,
          displayName: targetUser.display_name,
          createdAt: new Date(result.member.created_at).toISOString(),
        },
        roleAssignmentId: result.roleAssignmentId ?? null,
      });
    },
  );

  router.delete(
    '/organizations/:orgId/members/:memberId',
    auth,
    requireOrgPermission(runtime, 'member:manage'),
    async (req: Request, res: Response) => {
      const orgId = String(req.params.orgId);
      const memberId = String(req.params.memberId);
      const callerId = req.auth!.userId;
      const info = clientInfo(req);

      await withTransaction(pool, async (client) => {
        // Serialize ownership checks with other member/role changes in this organization.
        await client.query('SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE', [orgId]);
        const memberResult = await client.query<{ id: string; user_id: string }>(
          'SELECT id, user_id FROM members WHERE id = $1 AND org_id = $2 FOR UPDATE',
          [memberId, orgId],
        );
        const member = memberResult.rows[0];
        if (!member) throw new AppError(404, 'member_not_found', 'Member not found');

        // Only owners on the organization root count as organization owners. Removing an
        // owner of the last root owner (directly or through a role revoke) is forbidden.
        const rootOwner = await client.query(
          `SELECT 1 FROM role_assignments
           WHERE org_id = $1 AND member_id = $2 AND resource_id = $1 AND role = 'owner'
           LIMIT 1`,
          [orgId, memberId],
        );
        if ((rootOwner.rowCount ?? 0) > 0) {
          const otherOwners = await client.query<{ count: string }>(
            `SELECT count(DISTINCT member_id)::text AS count
             FROM role_assignments
             WHERE org_id = $1 AND resource_id = $1 AND role = 'owner' AND member_id <> $2`,
            [orgId, memberId],
          );
          if (Number(otherOwners.rows[0]?.count ?? 0) === 0) {
            throw new AppError(409, 'last_owner', 'The last owner of an organization cannot be removed');
          }
        }

        await client.query('DELETE FROM members WHERE id = $1 AND org_id = $2', [memberId, orgId]);
        await appendAudit(
          pool,
          {
            orgId,
            actorType: 'user',
            actorId: callerId,
            action: 'member.removed',
            resourceType: 'member',
            resourceId: memberId,
            metadata: { userId: member.user_id },
            ...info,
          },
          client,
        );
      });

      res.json({ removed: true });
    },
  );

  // --------------------------------------------------------- role assignments
  router.get(
    '/organizations/:orgId/role-assignments',
    auth,
    requireOrgPermission(runtime, 'member:read'),
    async (req: Request, res: Response) => {
      const orgId = String(req.params.orgId);
      const result = await pool.query<{
        id: string;
        member_id: string;
        user_id: string;
        email: string;
        role: string;
        resource_id: string;
        created_at: Date;
      }>(
        `SELECT ra.id, ra.member_id, m.user_id, u.email, ra.role, ra.resource_id, ra.created_at
         FROM role_assignments ra
         JOIN members m ON m.id = ra.member_id AND m.org_id = ra.org_id
         JOIN users u ON u.id = m.user_id
         WHERE ra.org_id = $1
         ORDER BY ra.created_at ASC`,
        [orgId],
      );
      res.json({
        roleAssignments: result.rows.map((row) => ({
          id: row.id,
          memberId: row.member_id,
          userId: row.user_id,
          email: row.email,
          role: row.role,
          resourceId: row.resource_id,
          createdAt: new Date(row.created_at).toISOString(),
        })),
      });
    },
  );

  router.post(
    '/organizations/:orgId/role-assignments',
    auth,
    requireOrgPermission(runtime, 'role:manage'),
    async (req: Request, res: Response) => {
      const orgId = String(req.params.orgId);
      const callerId = req.auth!.userId;
      const body = roleAssignmentSchema.parse(req.body);
      const info = clientInfo(req);
      const targetResourceId = body.resourceId ?? orgId;

      const targetResource = await getResourceById(pool, targetResourceId);
      if (!targetResource || targetResource.org_id !== orgId) {
        throw new AppError(400, 'invalid_resource', 'Resource does not belong to this organization');
      }

      const userResult = body.userId
        ? await pool.query<{ id: string; email: string }>('SELECT id, email FROM users WHERE id = $1', [body.userId])
        : await pool.query<{ id: string; email: string }>(
            'SELECT id, email FROM users WHERE lower(email) = lower($1)',
            [normalizeEmail(body.email!)],
          );
      const targetUser = userResult.rows[0];
      if (!targetUser) throw new AppError(404, 'user_not_found', 'No account exists for that user');

      const memberResult = await pool.query<{ id: string }>(
        'SELECT id FROM members WHERE org_id = $1 AND user_id = $2',
        [orgId, targetUser.id],
      );
      const member = memberResult.rows[0];
      if (!member) throw new AppError(400, 'not_a_member', 'The user must be a member of the organization first');

      const created = await withTransaction(pool, async (client) => {
        const inserted = await client.query<{ id: string; created_at: Date }>(
          `INSERT INTO role_assignments (org_id, member_id, resource_id, role, created_by)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (org_id, member_id, resource_id, role) DO NOTHING
           RETURNING id, created_at`,
          [orgId, member.id, targetResourceId, body.role, callerId],
        );
        const assignment = inserted.rows[0];
        if (!assignment) {
          throw new AppError(409, 'role_already_assigned', 'This role is already assigned on that resource');
        }
        await appendAudit(
          pool,
          {
            orgId,
            actorType: 'user',
            actorId: callerId,
            action: 'role.assigned',
            resourceType: 'role_assignment',
            resourceId: assignment.id,
            metadata: {
              memberId: member.id,
              userId: targetUser.id,
              role: body.role,
              resourceId: targetResourceId,
            },
            ...info,
          },
          client,
        );
        return assignment;
      });

      res.status(201).json({
        roleAssignment: {
          id: created.id,
          memberId: member.id,
          userId: targetUser.id,
          email: targetUser.email,
          role: body.role,
          resourceId: targetResourceId,
          createdAt: new Date(created.created_at).toISOString(),
        },
      });
    },
  );

  router.delete('/role-assignments/:assignmentId', auth, async (req: Request, res: Response) => {
    const assignmentId = String(req.params.assignmentId);
    const callerId = req.auth!.userId;
    const info = clientInfo(req);

    await withTransaction(pool, async (client) => {
      const initial = await client.query<{ org_id: string }>(
        'SELECT org_id FROM role_assignments WHERE id = $1',
        [assignmentId],
      );
      const orgId = initial.rows[0]?.org_id;
      if (!orgId) throw new AppError(404, 'role_assignment_not_found', 'Role assignment not found');

      // Serialize with member removal and other owner-role changes in this organization.
      await client.query('SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE', [orgId]);

      const existing = await client.query<{
        id: string;
        org_id: string;
        member_id: string;
        resource_id: string;
        role: string;
        user_id: string;
      }>(
        `SELECT ra.id, ra.org_id, ra.member_id, ra.resource_id, ra.role, m.user_id
         FROM role_assignments ra
         JOIN members m ON m.id = ra.member_id AND m.org_id = ra.org_id
         WHERE ra.id = $1 AND ra.org_id = $2
         FOR UPDATE OF ra`,
        [assignmentId, orgId],
      );
      const assignment = existing.rows[0];
      if (!assignment) throw new AppError(404, 'role_assignment_not_found', 'Role assignment not found');

      const resource = await getResourceById(client, assignment.resource_id);
      if (!resource || resource.org_id !== assignment.org_id) {
        throw new AppError(404, 'role_assignment_not_found', 'Role assignment not found');
      }
      await assertPermission(client, callerId, assignment.org_id, assignment.resource_id, 'role:manage');

      // Only owners on the organization root count as organization owners; revoking the
      // final root owner role would leave the organization without an owner.
      if (assignment.role === 'owner' && assignment.resource_id === assignment.org_id) {
        const otherOwners = await client.query<{ count: string }>(
          `SELECT count(DISTINCT member_id)::text AS count
           FROM role_assignments
           WHERE org_id = $1 AND resource_id = $1 AND role = 'owner' AND id <> $2`,
          [assignment.org_id, assignment.id],
        );
        if (Number(otherOwners.rows[0]?.count ?? 0) === 0) {
          throw new AppError(409, 'last_owner', 'The last owner of an organization cannot be removed');
        }
      }

      await client.query('DELETE FROM role_assignments WHERE id = $1 AND org_id = $2', [
        assignment.id,
        assignment.org_id,
      ]);
      await appendAudit(
        pool,
        {
          orgId: assignment.org_id,
          actorType: 'user',
          actorId: callerId,
          action: 'role.revoked',
          resourceType: 'role_assignment',
          resourceId: assignment.id,
          metadata: {
            memberId: assignment.member_id,
            userId: assignment.user_id,
            role: assignment.role,
            resourceId: assignment.resource_id,
          },
          ...info,
        },
        client,
      );
    });

    res.json({ revoked: true });
  });

  // ------------------------------------------------------------ org audit log
  router.get(
    '/organizations/:orgId/audit-logs',
    auth,
    requireOrgPermission(runtime, 'audit:read'),
    async (req: Request, res: Response) => {
      const orgId = String(req.params.orgId);
      const limitRaw = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 100;
      const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), 500) : 100;
      const beforeSeqRaw =
        typeof req.query.beforeSeq === 'string' ? Number.parseInt(req.query.beforeSeq, 10) : undefined;
      const beforeSeq = beforeSeqRaw !== undefined && Number.isFinite(beforeSeqRaw) ? beforeSeqRaw : null;

      const result = await pool.query<AuditRow>(
        `SELECT * FROM audit_logs
         WHERE org_id = $1 AND ($2::bigint IS NULL OR seq < $2)
         ORDER BY seq DESC
         LIMIT $3`,
        [orgId, beforeSeq, limit],
      );
      res.json({
        entries: result.rows.map((raw) => {
          const record = mapAuditRow(raw);
          return {
            id: record.id,
            seq: record.seq,
            orgId: record.orgId,
            actorType: record.actorType,
            actorId: record.actorId,
            action: record.action,
            resourceType: record.resourceType,
            resourceId: record.resourceId,
            metadata: record.metadata,
            ip: record.ip,
            userAgent: record.userAgent,
            createdAt: record.createdAt.toISOString(),
            prevHash: record.prevHash,
            hash: record.hash,
          };
        }),
      });
    },
  );

  return router;
}
