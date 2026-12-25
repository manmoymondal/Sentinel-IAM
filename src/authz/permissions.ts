export const ROLES = ['owner', 'admin', 'developer', 'auditor'] as const;
export type Role = (typeof ROLES)[number];

export const PERMISSIONS = [
  'org:read',
  'org:update',
  'org:delete',
  'member:read',
  'member:manage',
  'role:manage',
  'resource:read',
  'resource:create',
  'resource:update',
  'resource:delete',
  'apikey:read',
  'apikey:create',
  'apikey:revoke',
  'audit:read',
  'audit:verify',
  'audit:checkpoint',
] as const;
export type Permission = (typeof PERMISSIONS)[number];

/**
 * Role definitions for Sentinel IAM.
 *
 * owner      — full control, including organization settings and checkpoints
 * admin      — manage members, roles, resources, API keys and audit verification
 * developer  — read the org, and create/update/delete resources in the scope granted
 *              (for example the Staging environment, but not Production)
 * auditor    — read-only access plus audit log reading and chain verification
 */
export const ROLE_PERMISSIONS: Record<Role, readonly Permission[]> = {
  owner: [...PERMISSIONS],
  admin: [
    'org:read',
    'org:update',
    'member:read',
    'member:manage',
    'role:manage',
    'resource:read',
    'resource:create',
    'resource:update',
    'resource:delete',
    'apikey:read',
    'apikey:create',
    'apikey:revoke',
    'audit:read',
    'audit:verify',
    'audit:checkpoint',
  ],
  developer: [
    'org:read',
    'resource:read',
    'resource:create',
    'resource:update',
    'resource:delete',
    'apikey:read',
    'apikey:create',
    'apikey:revoke',
  ],
  auditor: [
    'org:read',
    'member:read',
    'resource:read',
    'apikey:read',
    'audit:read',
    'audit:verify',
  ],
};

export function isRole(value: string): value is Role {
  return (ROLES as readonly string[]).includes(value);
}

export function roleHasPermission(role: Role, permission: Permission): boolean {
  return ROLE_PERMISSIONS[role].includes(permission);
}

export function rolesWithPermission(permission: Permission): Role[] {
  return ROLES.filter((role) => roleHasPermission(role, permission));
}
