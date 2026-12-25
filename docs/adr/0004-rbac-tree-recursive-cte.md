# ADR 0004 — Resource-tree RBAC evaluated with a recursive CTE

- **Status**: Accepted
- **Date**: 2026-12-25

## Context

Stage 3 needs multi-tenant organizations with roles (Owner, Admin, Developer, Auditor) scoped
to a tree of Organization → Environment → Project nodes. A developer granted access on Staging
must be able to operate on Staging and its projects but not Production; resource access must
never cross organizations. The syllabus explicitly asks for a `WITH RECURSIVE` permission query,
a `parent_id` index, deny-by-default middleware, and audit of permission changes.

## Decision

- **Model**: `organizations` hold tenant metadata; every organization has a root row in
  `resources` whose `id` equals the organization id (`type='organization'`). Environments and
  projects are additional `resources` rows with `parent_id` pointing to their parent and
  `org_id` denormalized for tenant scoping. `is_production` is set on the Production
  environment and copied to projects created under it.
- **Composite tenant keys**: `resources` has `UNIQUE (org_id, id)` and a self-referencing
  composite FK `(org_id, parent_id) → resources(org_id, id) ON DELETE CASCADE`. `members`
  has `PRIMARY KEY (org_id, id)` and `UNIQUE (org_id, user_id)`. `role_assignments` has
  composite FKs to `members(org_id, id)` and `resources(org_id, id)`. These make cross-tenant
  links impossible at the database layer, independent of application checks. Indexes cover
  `resources(parent_id)`, `resources(org_id)`, membership by user, and role assignments by
  resource/member. A unique expression index prevents sibling slug collisions within an org.
- **Roles and permissions**: `src/authz/permissions.ts` defines a static role→permission map:
  - Owner: all permissions.
  - Admin: all except `org:delete` (no organization delete route is exposed).
  - Developer: `org:read`, `resource:read/create/update/delete`, `apikey:read/create/revoke`.
  - Auditor: `org:read`, `member:read`, `resource:read`, `apikey:read`, `audit:read`,
    `audit:verify`.
- **Recursive permission query** (`getUserRolesForResource`): a `WITH RECURSIVE ancestors` CTE
  starts at the requested resource constrained by `id = $2 AND org_id = $1`, walks
  `parent_id` upward joining on both `r.id = a.parent_id AND r.org_id = a.org_id`, then joins
  `role_assignments` on `(resource_id, org_id)` and `members` on `(member_id, org_id)` filtered
  by `m.user_id = $3`. The caller has a permission if any inherited role grants it. A role on
  Staging therefore applies to Staging and its projects, but not to Production or the org root.
- **Enforcement**: `requirePermission(runtime, permission, resolver)` resolves the target
  resource id, loads the row, and checks the recursive query; it denies (403) if the resolver
  returns nothing or the target does not exist, unless the route opts into `404` for missing
  resources. Organization routes use `requireOrgPermission` against the root resource.
  `GET /organizations/:orgId/resources` requires membership then filters each row by
  `resource:read` so the list only exposes the caller's visible subtree.
- **Member/role management**: adding a member requires `member:manage` on the root, plus
  `role:manage` on the target resource when a role is included. Role creation/revocation and
  member additions/removals are written to the audit chain in the same transaction. An
  organization must always retain at least one **root owner** (`role = 'owner'` on
  `resource_id = org_id`): removing the last root owner member or revoking that role assignment
  returns `409 last_owner`; owner roles on subtrees do not count toward this invariant.
  Member removal and role revocation lock the organization row before checking ownership so
  concurrent requests cannot remove both of the last two root owners.
- **Audited mutations**: `organization.created/updated`, `environment.created`,
  `project.created`, `resource.updated`, `resource.deleted`, `resource.deleted_production`,
  `member.added/removed`, `role.assigned/revoked`.

## Consequences

- Positive: role assignments compose naturally over the tree; one indexed recursive query
  decides access; composite FKs provide defense in depth; deny-by-default middleware prevents
  forgotten checks; permission changes take effect immediately and are audited.
- Negative: each permission check is a DB round-trip (acceptable at this scale; could cache
  role closure later with invalidation). Deep trees make the recursive walk longer but
  `parent_id` is indexed. Moving resources between parents is not supported via the API, which
  keeps inherited scopes predictable.
- Alternatives rejected: flat org-level roles cannot express Staging vs Production; ReBAC/
  Zanzibar-style relation tuples are optional in the syllabus and add substantial machinery;
  Postgres row-level security would duplicate policy in another language and complicate the
  audit/migration story.

## References

`migrations/003_organizations_authz.sql`, `src/authz/permissions.ts`, `src/authz/service.ts`,
`src/authz/routes.ts`, `tests/stage3-authz.test.ts`.
