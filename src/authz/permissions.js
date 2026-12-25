export const ROLES = ['owner', 'admin', 'developer', 'auditor'];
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
];
/**
 * Role definitions for Sentinel IAM.
 *
 * owner      — full control, including organization settings and checkpoints
 * admin      — manage members, roles, resources, API keys and audit verification
 * developer  — read the org, and create/update/delete resources in the scope granted
 *              (for example the Staging environment, but not Production)
 * auditor    — read-only access plus audit log reading and chain verification
 */
export const ROLE_PERMISSIONS = {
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
export function isRole(value) {
  return ROLES.includes(value);
}
export function roleHasPermission(role, permission) {
  return ROLE_PERMISSIONS[role].includes(permission);
}
export function rolesWithPermission(permission) {
  return ROLES.filter((role) => roleHasPermission(role, permission));
}
