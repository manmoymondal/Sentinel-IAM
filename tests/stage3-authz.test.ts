import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createEnvironment,
  createOrganization,
  createProject,
  createTestContext,
  registerAndLogin,
  registerUser,
  uniqueEmail,
  type LoggedInUser,
  type TestContext,
} from './helpers/context.js';

interface OrgFixture {
  owner: LoggedInUser;
  org: { id: string; slug: string };
  staging: { id: string; name: string };
  production: { id: string; name: string };
  stagingProject: { id: string; name: string };
  productionProject: { id: string; name: string };
}

describe('Stage 3 — organizations and permissions', () => {
  let ctx: TestContext;

  beforeAll(async () => {
    ctx = await createTestContext();
  });

  afterAll(async () => {
    await ctx.close();
  });

  async function setupOrg(prefix = 'org'): Promise<OrgFixture> {
    const owner = await registerAndLogin(ctx, uniqueEmail(`${prefix}-owner`));
    const org = await createOrganization(ctx, owner.token, `${prefix} Inc`);
    const staging = await createEnvironment(ctx, owner.token, org.id, 'Staging', { slug: 'staging' });
    const production = await createEnvironment(ctx, owner.token, org.id, 'Production', {
      slug: 'production',
      isProduction: true,
    });
    const stagingProject = await createProject(ctx, owner.token, staging.id, 'Web App');
    const productionProject = await createProject(ctx, owner.token, production.id, 'Billing API');
    return { owner, org, staging, production, stagingProject, productionProject };
  }

  async function addMemberWithRole(
    fixture: OrgFixture,
    email: string,
    role: 'owner' | 'admin' | 'developer' | 'auditor',
    resourceId: string,
  ): Promise<{ memberId: string; roleAssignmentId: string }> {
    const res = await ctx.request
      .post(`/organizations/${fixture.org.id}/members`)
      .set('Authorization', `Bearer ${fixture.owner.token}`)
      .send({ email, role, resourceId });
    expect(res.status).toBe(201);
    return {
      memberId: res.body.member.id as string,
      roleAssignmentId: res.body.roleAssignmentId as string,
    };
  }

  it('models Organization, Environment and Project as a tenant-scoped tree', async () => {
    const f = await setupOrg('tree');
    const resources = await ctx.pool.query<{
      id: string;
      parent_id: string | null;
      type: string;
      org_id: string;
      is_production: boolean;
    }>('SELECT id, parent_id, type, org_id, is_production FROM resources WHERE org_id = $1', [f.org.id]);
    expect(resources.rowCount).toBe(5);
    const byId = new Map(resources.rows.map((r) => [r.id, r]));
    expect(byId.get(f.org.id)).toMatchObject({ parent_id: null, type: 'organization' });
    expect(byId.get(f.staging.id)).toMatchObject({ parent_id: f.org.id, type: 'environment', is_production: false });
    expect(byId.get(f.production.id)).toMatchObject({ parent_id: f.org.id, type: 'environment', is_production: true });
    expect(byId.get(f.stagingProject.id)).toMatchObject({ parent_id: f.staging.id, type: 'project', is_production: false });
    expect(byId.get(f.productionProject.id)).toMatchObject({ parent_id: f.production.id, type: 'project', is_production: true });

    const index = await ctx.pool.query(
      'SELECT indexname FROM pg_indexes WHERE schemaname = current_schema() AND tablename = $1 AND indexname = $2',
      ['resources', 'resources_parent_id_idx'],
    );
    expect(index.rowCount).toBe(1);

    const ownerList = await ctx.request
      .get(`/organizations/${f.org.id}/resources`)
      .set('Authorization', `Bearer ${f.owner.token}`);
    expect(ownerList.status).toBe(200);
    expect(ownerList.body.resources).toHaveLength(5);
  });

  it('denies by default for a member without a role and for non-members', async () => {
    const f = await setupOrg('deny');
    const member = await registerAndLogin(ctx, uniqueEmail('no-role'));
    const add = await ctx.request
      .post(`/organizations/${f.org.id}/members`)
      .set('Authorization', `Bearer ${f.owner.token}`)
      .send({ email: member.email });
    expect(add.status).toBe(201);
    expect(add.body.roleAssignmentId).toBeNull();

    // The member exists but has no role => default deny.
    const getOrg = await ctx.request
      .get(`/organizations/${f.org.id}`)
      .set('Authorization', `Bearer ${member.token}`);
    expect(getOrg.status).toBe(403);
    const patch = await ctx.request
      .patch(`/resources/${f.stagingProject.id}`)
      .set('Authorization', `Bearer ${member.token}`)
      .send({ name: 'Hacked' });
    expect(patch.status).toBe(403);
    const createEnv = await ctx.request
      .post(`/organizations/${f.org.id}/environments`)
      .set('Authorization', `Bearer ${member.token}`)
      .send({ name: 'Intruder Env' });
    expect(createEnv.status).toBe(403);

    // Malformed path identifiers are rejected as bad input rather than a 500.
    const malformedId = await ctx.request
      .get('/organizations/not-a-uuid')
      .set('Authorization', `Bearer ${member.token}`);
    expect(malformedId.status).toBe(400);
    expect(malformedId.body.error).toBe('invalid_identifier');

    // Member can call the filtered listing but sees nothing without resource:read.
    const list = await ctx.request
      .get(`/organizations/${f.org.id}/resources`)
      .set('Authorization', `Bearer ${member.token}`);
    expect(list.status).toBe(200);
    expect(list.body.resources).toHaveLength(0);

    // A non-member is denied even the filtered listing.
    const stranger = await registerAndLogin(ctx, uniqueEmail('stranger'));
    const strangerList = await ctx.request
      .get(`/organizations/${f.org.id}/resources`)
      .set('Authorization', `Bearer ${stranger.token}`);
    expect(strangerList.status).toBe(403);
    const strangerOrg = await ctx.request
      .get(`/organizations/${f.org.id}`)
      .set('Authorization', `Bearer ${stranger.token}`);
    expect(strangerOrg.status).toBe(403);
  });

  it('lets a developer change Staging (and its projects) but not Production', async () => {
    const f = await setupOrg('dev');
    const developer = await registerAndLogin(ctx, uniqueEmail('developer'));
    await addMemberWithRole(f, developer.email, 'developer', f.staging.id);

    const list = await ctx.request
      .get(`/organizations/${f.org.id}/resources`)
      .set('Authorization', `Bearer ${developer.token}`);
    expect(list.status).toBe(200);
    const names = (list.body.resources as Array<{ name: string }>).map((r) => r.name);
    expect(names).toContain('Staging');
    expect(names).toContain('Web App');
    expect(names).not.toContain('Production');
    expect(names).not.toContain('Billing API');
    expect(names).not.toContain('dev Inc');

    // Staging project can be changed (permission inherited from Staging environment).
    const patchStaging = await ctx.request
      .patch(`/resources/${f.stagingProject.id}`)
      .set('Authorization', `Bearer ${developer.token}`)
      .send({ name: 'Web App v2' });
    expect(patchStaging.status).toBe(200);
    expect(patchStaging.body.resource.name).toBe('Web App v2');

    // Developer can also create a project inside Staging.
    const newStagingProject = await ctx.request
      .post(`/environments/${f.staging.id}/projects`)
      .set('Authorization', `Bearer ${developer.token}`)
      .send({ name: 'Worker' });
    expect(newStagingProject.status).toBe(201);

    // Production is outside the granted subtree.
    const patchProduction = await ctx.request
      .patch(`/resources/${f.productionProject.id}`)
      .set('Authorization', `Bearer ${developer.token}`)
      .send({ name: 'Compromised' });
    expect(patchProduction.status).toBe(403);
    expect(patchProduction.body.error).toBe('forbidden');

    const createProductionProject = await ctx.request
      .post(`/environments/${f.production.id}/projects`)
      .set('Authorization', `Bearer ${developer.token}`)
      .send({ name: 'Evil' });
    expect(createProductionProject.status).toBe(403);

    const deleteProduction = await ctx.request
      .delete(`/resources/${f.productionProject.id}`)
      .set('Authorization', `Bearer ${developer.token}`);
    expect(deleteProduction.status).toBe(403);
  });

  it('isolates organizations and enforces tenant-scoped composite foreign keys', async () => {
    const a = await setupOrg('alpha');
    const b = await setupOrg('beta');
    const devA = await registerAndLogin(ctx, uniqueEmail('alpha-dev'));
    await addMemberWithRole(a, devA.email, 'developer', a.staging.id);

    // Owner of A cannot touch B's resources, even though they are an owner somewhere.
    const crossPatch = await ctx.request
      .patch(`/resources/${b.stagingProject.id}`)
      .set('Authorization', `Bearer ${a.owner.token}`)
      .send({ name: 'Cross-tenant' });
    expect(crossPatch.status).toBe(403);
    const crossGetOrg = await ctx.request
      .get(`/organizations/${b.org.id}`)
      .set('Authorization', `Bearer ${a.owner.token}`);
    expect(crossGetOrg.status).toBe(403);
    const crossEnv = await ctx.request
      .post(`/organizations/${b.org.id}/environments`)
      .set('Authorization', `Bearer ${a.owner.token}`)
      .send({ name: 'Cross Env' });
    expect(crossEnv.status).toBe(403);

    // Developer scoped to A's Staging cannot read B at all.
    const devReadB = await ctx.request
      .get(`/organizations/${b.org.id}/resources`)
      .set('Authorization', `Bearer ${devA.token}`);
    expect(devReadB.status).toBe(403);

    // Assigning a role in A on a resource from B is rejected by the application...
    const crossRole = await ctx.request
      .post(`/organizations/${a.org.id}/role-assignments`)
      .set('Authorization', `Bearer ${a.owner.token}`)
      .send({ email: devA.email, role: 'admin', resourceId: b.staging.id });
    expect(crossRole.status).toBe(400);
    expect(crossRole.body.error).toBe('invalid_resource');

    // ...and the composite foreign key rejects it at the database level too.
    await expect(
      ctx.pool.query(
        `INSERT INTO resources (org_id, parent_id, type, name, slug)
         VALUES ($1, $2, 'environment', 'Bad Parent', 'bad-parent')`,
        [a.org.id, b.staging.id],
      ),
    ).rejects.toMatchObject({ code: '23503' });

    const memberA = await ctx.pool.query<{ id: string }>(
      'SELECT id FROM members WHERE org_id = $1 AND user_id = $2',
      [a.org.id, a.owner.userId],
    );
    await expect(
      ctx.pool.query(
        `INSERT INTO role_assignments (org_id, member_id, resource_id, role)
         VALUES ($1, $2, $3, 'admin')`,
        [b.org.id, memberA.rows[0]!.id, b.org.id],
      ),
    ).rejects.toMatchObject({ code: '23503' });
  });

  it('records member and permission changes in the audit log and revokes access immediately', async () => {
    const f = await setupOrg('audit');
    const developer = await registerAndLogin(ctx, uniqueEmail('audit-dev'));
    const { memberId, roleAssignmentId } = await addMemberWithRole(f, developer.email, 'developer', f.staging.id);

    const beforeRevoke = await ctx.request
      .patch(`/resources/${f.stagingProject.id}`)
      .set('Authorization', `Bearer ${developer.token}`)
      .send({ name: 'Allowed Change' });
    expect(beforeRevoke.status).toBe(200);

    const auditsAfterAdd = await ctx.request
      .get(`/organizations/${f.org.id}/audit-logs`)
      .set('Authorization', `Bearer ${f.owner.token}`);
    const actionsAfterAdd = (auditsAfterAdd.body.entries as Array<{ action: string }>).map((e) => e.action);
    expect(actionsAfterAdd).toContain('member.added');
    expect(actionsAfterAdd).toContain('role.assigned');

    // Revoke the role assignment.
    const revoke = await ctx.request
      .delete(`/role-assignments/${roleAssignmentId}`)
      .set('Authorization', `Bearer ${f.owner.token}`);
    expect(revoke.status).toBe(200);

    const afterRevoke = await ctx.request
      .patch(`/resources/${f.stagingProject.id}`)
      .set('Authorization', `Bearer ${developer.token}`)
      .send({ name: 'Should Fail' });
    expect(afterRevoke.status).toBe(403);

    const auditRows = await ctx.pool.query<{ action: string; actor_id: string; metadata: Record<string, unknown> }>(
      'SELECT action, actor_id, metadata FROM audit_logs WHERE org_id = $1 ORDER BY seq ASC',
      [f.org.id],
    );
    const roleRevoked = auditRows.rows.find((r) => r.action === 'role.revoked');
    expect(roleRevoked).toBeDefined();
    expect(roleRevoked!.actor_id).toBe(f.owner.userId);
    expect(roleRevoked!.metadata).toMatchObject({
      memberId,
      role: 'developer',
      resourceId: f.staging.id,
    });

    // Removing a member removes all their roles and revokes access.
    const remove = await ctx.request
      .delete(`/organizations/${f.org.id}/members/${memberId}`)
      .set('Authorization', `Bearer ${f.owner.token}`);
    expect(remove.status).toBe(200);
    const afterRemove = await ctx.request
      .get(`/organizations/${f.org.id}/resources`)
      .set('Authorization', `Bearer ${developer.token}`);
    expect(afterRemove.status).toBe(403);

    // The last owner cannot be removed.
    const members = await ctx.request
      .get(`/organizations/${f.org.id}/members`)
      .set('Authorization', `Bearer ${f.owner.token}`);
    const ownerMember = (members.body.members as Array<{ id: string; userId: string }>).find(
      (m) => m.userId === f.owner.userId,
    )!;
    const removeLastOwner = await ctx.request
      .delete(`/organizations/${f.org.id}/members/${ownerMember.id}`)
      .set('Authorization', `Bearer ${f.owner.token}`);
    expect(removeLastOwner.status).toBe(409);
    expect(removeLastOwner.body.error).toBe('last_owner');
  });

  it('protects the final owner on the organization root against role revocation and subtree owners', async () => {
    const f = await setupOrg('owner-guard');
    const second = await registerAndLogin(ctx, uniqueEmail('owner-guard-second'));

    // An owner role on Staging does not make someone an organization (root) owner.
    await addMemberWithRole(f, second.email, 'owner', f.staging.id);
    const rootOwner = await ctx.pool.query<{ id: string; member_id: string }>(
      `SELECT id, member_id FROM role_assignments
       WHERE org_id = $1 AND resource_id = $1 AND role = 'owner'`,
      [f.org.id],
    );
    expect(rootOwner.rowCount).toBe(1);
    const rootOwnerAssignmentId = rootOwner.rows[0]!.id;
    const rootOwnerMemberId = rootOwner.rows[0]!.member_id;

    const revokeLast = await ctx.request
      .delete(`/role-assignments/${rootOwnerAssignmentId}`)
      .set('Authorization', `Bearer ${f.owner.token}`);
    expect(revokeLast.status).toBe(409);
    expect(revokeLast.body.error).toBe('last_owner');

    const removeLast = await ctx.request
      .delete(`/organizations/${f.org.id}/members/${rootOwnerMemberId}`)
      .set('Authorization', `Bearer ${f.owner.token}`);
    expect(removeLast.status).toBe(409);
    expect(removeLast.body.error).toBe('last_owner');

    // Promote the Staging owner to root owner; now the first owner's root role can be revoked.
    const promote = await ctx.request
      .post(`/organizations/${f.org.id}/role-assignments`)
      .set('Authorization', `Bearer ${f.owner.token}`)
      .send({ email: second.email, role: 'owner', resourceId: f.org.id });
    expect(promote.status).toBe(201);

    const revokeFirst = await ctx.request
      .delete(`/role-assignments/${rootOwnerAssignmentId}`)
      .set('Authorization', `Bearer ${f.owner.token}`);
    expect(revokeFirst.status).toBe(200);

    const secondReads = await ctx.request
      .get(`/organizations/${f.org.id}`)
      .set('Authorization', `Bearer ${second.token}`);
    expect(secondReads.status).toBe(200);
    const firstAfter = await ctx.request
      .get(`/organizations/${f.org.id}`)
      .set('Authorization', `Bearer ${f.owner.token}`);
    expect(firstAfter.status).toBe(403);

    // The promoted owner is now the only root owner and cannot lose that role or membership.
    const assignments = await ctx.request
      .get(`/organizations/${f.org.id}/role-assignments`)
      .set('Authorization', `Bearer ${second.token}`);
    const secondRootOwner = (
      assignments.body.roleAssignments as Array<{ id: string; resourceId: string; role: string }>
    ).find((ra) => ra.resourceId === f.org.id && ra.role === 'owner');
    expect(secondRootOwner).toBeDefined();

    const revokeSecond = await ctx.request
      .delete(`/role-assignments/${secondRootOwner!.id}`)
      .set('Authorization', `Bearer ${second.token}`);
    expect(revokeSecond.status).toBe(409);
    expect(revokeSecond.body.error).toBe('last_owner');

    const members = await ctx.request
      .get(`/organizations/${f.org.id}/members`)
      .set('Authorization', `Bearer ${second.token}`);
    const secondMember = (
      members.body.members as Array<{ id: string; userId: string }>
    ).find((m) => m.userId === second.userId);
    expect(secondMember).toBeDefined();
    const removeSecond = await ctx.request
      .delete(`/organizations/${f.org.id}/members/${secondMember!.id}`)
      .set('Authorization', `Bearer ${second.token}`);
    expect(removeSecond.status).toBe(409);
    expect(removeSecond.body.error).toBe('last_owner');
  });

  it('gives auditors read-only access plus audit verification, and hides verify from developers', async () => {
    const f = await setupOrg('auditor');
    const auditor = await registerAndLogin(ctx, uniqueEmail('auditor'));
    await addMemberWithRole(f, auditor.email, 'auditor', f.org.id);
    const developer = await registerAndLogin(ctx, uniqueEmail('dev-verify'));
    await addMemberWithRole(f, developer.email, 'developer', f.staging.id);

    const readOrg = await ctx.request
      .get(`/organizations/${f.org.id}`)
      .set('Authorization', `Bearer ${auditor.token}`);
    expect(readOrg.status).toBe(200);

    const audits = await ctx.request
      .get(`/organizations/${f.org.id}/audit-logs`)
      .set('Authorization', `Bearer ${auditor.token}`);
    expect(audits.status).toBe(200);
    expect(Array.isArray(audits.body.entries)).toBe(true);

    const verify = await ctx.request
      .get(`/audit-logs/verify?orgId=${f.org.id}`)
      .set('Authorization', `Bearer ${auditor.token}`);
    expect(verify.status).toBe(200);
    expect(verify.body.ok).toBe(true);
    expect(verify.body.errors).toEqual([]);
    expect(verify.body.chainHead.seq).toBeGreaterThan(0);

    // Auditors cannot mutate resources or create checkpoints.
    const mutate = await ctx.request
      .patch(`/resources/${f.stagingProject.id}`)
      .set('Authorization', `Bearer ${auditor.token}`)
      .send({ name: 'Auditor Edit' });
    expect(mutate.status).toBe(403);
    const checkpoint = await ctx.request
      .post('/audit-logs/checkpoint')
      .set('Authorization', `Bearer ${auditor.token}`);
    expect(checkpoint.status).toBe(403);

    // Developers can neither read org audit logs nor call the verifier.
    const devLogs = await ctx.request
      .get(`/organizations/${f.org.id}/audit-logs`)
      .set('Authorization', `Bearer ${developer.token}`);
    expect(devLogs.status).toBe(403);
    const devVerifyOrg = await ctx.request
      .get(`/audit-logs/verify?orgId=${f.org.id}`)
      .set('Authorization', `Bearer ${developer.token}`);
    expect(devVerifyOrg.status).toBe(403);
    const devVerifyGlobal = await ctx.request
      .get('/audit-logs/verify')
      .set('Authorization', `Bearer ${developer.token}`);
    expect(devVerifyGlobal.status).toBe(403);

    // Unauthenticated callers are rejected.
    const anon = await ctx.request.get('/audit-logs/verify');
    expect(anon.status).toBe(401);
  });
});
