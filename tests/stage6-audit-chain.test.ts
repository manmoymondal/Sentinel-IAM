import { randomUUID } from 'node:crypto';
import { readFile, readdir, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { decodeJwt, decodeProtectedHeader } from 'jose';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createEnvironment,
  createOrganization,
  createTestContext,
  registerAndLogin,
  uniqueEmail,
  type LoggedInUser,
  type TestContext,
} from './helpers/context.js';
import {
  computeAuditHash,
  ensureAuditChainReady,
  GENESIS_HASH,
  mapAuditRow,
  type AuditHashInput,
  type AuditRow,
} from '../src/audit/chain.js';
import {
  CHECKPOINT_TYPE,
  listCheckpointFiles,
  readLatestCheckpoint,
  verifyLatestCheckpoint,
} from '../src/audit/checkpoint.js';
import { verifyAuditChain } from '../src/audit/verify.js';

function checkpointPath(dir: string, seq: number): string {
  return path.join(dir, `checkpoint-${String(seq).padStart(20, '0')}.json`);
}

function hashInputFromRow(row: AuditRow, overrides: Partial<AuditHashInput> = {}): AuditHashInput {
  const record = mapAuditRow(row);
  return {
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
    createdAt: record.createdAt,
    ...overrides,
  };
}

async function reinsertAuditRow(ctx: TestContext, row: AuditRow): Promise<void> {
  await ctx.pool.query(
    `INSERT INTO audit_logs
       (id, seq, org_id, actor_type, actor_id, action, resource_type, resource_id,
        metadata, ip, user_agent, created_at, prev_hash, hash)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12, $13, $14)`,
    [
      row.id,
      row.seq,
      row.org_id,
      row.actor_type,
      row.actor_id,
      row.action,
      row.resource_type,
      row.resource_id,
      JSON.stringify(row.metadata ?? {}),
      row.ip,
      row.user_agent,
      row.created_at,
      row.prev_hash,
      row.hash,
    ],
  );
}

describe('Stage 6 — tamper-evident audit logs', () => {
  let ctx: TestContext;
  let owner: LoggedInUser;
  let orgId: string;
  let checkpointSeq: number;
  let checkpointHash: string;

  beforeAll(async () => {
    ctx = await createTestContext();
  });

  afterAll(async () => {
    await ctx.close();
  });

  it('creates a signed genesis checkpoint for an empty audit log at startup', async () => {
    const result = await verifyAuditChain(ctx.pool, ctx.runtime.signing, ctx.config.checkpointDir);
    expect(result.ok).toBe(true);
    expect(result.errors).toEqual([]);
    expect(result.checkedRows).toBe(0);
    expect(result.chainHead).toEqual({ seq: 0, hash: GENESIS_HASH });
    expect(result.checkpoint).toMatchObject({ seq: 0, hash: GENESIS_HASH, signatureValid: true });

    const files = await readdir(ctx.config.checkpointDir);
    expect(files).toContain('checkpoint-00000000000000000000.json');
    const latest = await readLatestCheckpoint(ctx.config.checkpointDir);
    expect(latest?.seq).toBe(0);
    expect(latest?.record.hash).toBe(GENESIS_HASH);

    const verification = await verifyLatestCheckpoint(ctx.runtime.signing, ctx.config.checkpointDir);
    expect(verification).toMatchObject({ present: true, valid: true });
    const header = decodeProtectedHeader(latest!.record.signature);
    expect(header).toMatchObject({ alg: 'ES256', kid: ctx.runtime.signing.kid });
    const payload = decodeJwt(latest!.record.signature);
    expect(payload).toMatchObject({
      typ: CHECKPOINT_TYPE,
      seq: 0,
      hash: GENESIS_HASH,
      createdAt: latest!.record.createdAt,
    });
  });

  it('chains audit rows and lets owners/admins sign and store checkpoints outside the database', async () => {
    owner = await registerAndLogin(ctx, uniqueEmail('audit-owner'));
    const org = await createOrganization(ctx, owner.token, 'Audit Inc');
    orgId = org.id;
    await createEnvironment(ctx, owner.token, orgId, 'Staging', { slug: 'staging' });

    const before = await ctx.pool.query<{ max: string | null }>(
      'SELECT max(seq)::text AS max FROM audit_logs',
    );
    const expectedAnchor = Number(before.rows[0]!.max);
    expect(expectedAnchor).toBeGreaterThanOrEqual(3);

    const cp = await ctx.request
      .post('/audit-logs/checkpoint')
      .set('Authorization', `Bearer ${owner.token}`);
    expect(cp.status).toBe(201);
    checkpointSeq = cp.body.checkpoint.seq as number;
    checkpointHash = cp.body.checkpoint.hash as string;
    expect(checkpointSeq).toBe(expectedAnchor);
    expect(checkpointHash).toMatch(/^[0-9a-f]{64}$/);

    // Checkpoint file is stored on disk (outside PostgreSQL) with a detached-style JWS.
    const fileContents = JSON.parse(
      await readFile(checkpointPath(ctx.config.checkpointDir, checkpointSeq), 'utf8'),
    ) as Record<string, unknown>;
    expect(fileContents).toEqual(cp.body.checkpoint);
    const header = decodeProtectedHeader(fileContents.signature as string);
    expect(header).toMatchObject({ alg: 'ES256', kid: ctx.runtime.signing.kid });
    const payload = decodeJwt(fileContents.signature as string);
    expect(payload).toMatchObject({
      typ: CHECKPOINT_TYPE,
      seq: checkpointSeq,
      hash: checkpointHash,
      createdAt: cp.body.checkpoint.createdAt,
    });

    // Written within the same transaction as an audit entry for the checkpoint action.
    const createdAudit = await ctx.pool.query<{ seq: string; prev_hash: string }>(
      "SELECT seq, prev_hash FROM audit_logs WHERE action = 'audit.checkpoint_created' AND resource_id = $1",
      [String(checkpointSeq)],
    );
    expect(createdAudit.rowCount).toBe(1);
    expect(createdAudit.rows[0]!.prev_hash).toBe(checkpointHash);
    expect(Number(createdAudit.rows[0]!.seq)).toBe(checkpointSeq + 1);

    const verify = await ctx.request
      .get('/audit-logs/verify')
      .set('Authorization', `Bearer ${owner.token}`);
    expect(verify.status).toBe(200);
    expect(verify.body.ok).toBe(true);
    expect(verify.body.errors).toEqual([]);
    expect(verify.body.checkedRows).toBe(checkpointSeq + 1);
    expect(verify.body.chainHead.seq).toBe(checkpointSeq + 1);
    expect(verify.body.checkpoint).toMatchObject({
      seq: checkpointSeq,
      hash: checkpointHash,
      signatureValid: true,
    });
  });

  it('detects a changed audit row via its stored hash', async () => {
    const rowRes = await ctx.pool.query<AuditRow>('SELECT * FROM audit_logs WHERE seq = 2');
    const original = rowRes.rows[0]!;
    const originalMetadata = original.metadata as Record<string, unknown>;

    await ctx.pool.query(
      "UPDATE audit_logs SET action = 'auth.login.tampered', metadata = '{\"tampered\":true}'::jsonb WHERE id = $1",
      [original.id],
    );

    const tampered = await verifyAuditChain(ctx.pool, ctx.runtime.signing, ctx.config.checkpointDir);
    expect(tampered.ok).toBe(false);
    expect(tampered.errors).toContainEqual({ seq: 2, reason: 'hash_mismatch' });
    // A changed payload alone does not alter the stored chain links.
    expect(tampered.errors.every((err) => err.reason === 'hash_mismatch')).toBe(true);

    const httpVerify = await ctx.request
      .get('/audit-logs/verify')
      .set('Authorization', `Bearer ${owner.token}`);
    expect(httpVerify.status).toBe(200);
    expect(httpVerify.body.ok).toBe(false);
    expect(httpVerify.body.errors).toContainEqual({ seq: 2, reason: 'hash_mismatch' });

    await ctx.pool.query('UPDATE audit_logs SET action = $1, metadata = $2::jsonb WHERE id = $3', [
      original.action,
      JSON.stringify(originalMetadata),
      original.id,
    ]);

    const restored = await verifyAuditChain(ctx.pool, ctx.runtime.signing, ctx.config.checkpointDir);
    expect(restored.ok).toBe(true);
    expect(restored.errors).toEqual([]);
  });

  it('detects a deleted audit row and a deleted checkpoint anchor row', async () => {
    const victimRes = await ctx.pool.query<AuditRow>('SELECT * FROM audit_logs WHERE seq = 3');
    const victim = victimRes.rows[0]!;
    await ctx.pool.query('DELETE FROM audit_logs WHERE id = $1', [victim.id]);

    const deleted = await verifyAuditChain(ctx.pool, ctx.runtime.signing, ctx.config.checkpointDir);
    expect(deleted.ok).toBe(false);
    // Row 4's prev_hash no longer matches the expected predecessor (row 2).
    expect(deleted.errors).toContainEqual(expect.objectContaining({ seq: 4, reason: 'prev_hash_mismatch' }));
    expect(deleted.checkedRows).toBe(checkpointSeq);

    await reinsertAuditRow(ctx, victim);
    const restoredAfterVictim = await verifyAuditChain(
      ctx.pool,
      ctx.runtime.signing,
      ctx.config.checkpointDir,
    );
    expect(restoredAfterVictim.ok).toBe(true);

    // Deleting the row anchored by the signed checkpoint must be called out explicitly.
    const anchorRes = await ctx.pool.query<AuditRow>('SELECT * FROM audit_logs WHERE seq = $1', [
      checkpointSeq,
    ]);
    const anchor = anchorRes.rows[0]!;
    await ctx.pool.query('DELETE FROM audit_logs WHERE id = $1', [anchor.id]);

    const missingAnchor = await verifyAuditChain(ctx.pool, ctx.runtime.signing, ctx.config.checkpointDir);
    expect(missingAnchor.ok).toBe(false);
    expect(missingAnchor.errors).toContainEqual(
      expect.objectContaining({ seq: checkpointSeq, reason: 'checkpoint_row_missing' }),
    );
    expect(missingAnchor.errors.some((err) => err.reason === 'prev_hash_mismatch')).toBe(true);

    await reinsertAuditRow(ctx, anchor);
    const restored = await verifyAuditChain(ctx.pool, ctx.runtime.signing, ctx.config.checkpointDir);
    expect(restored.ok).toBe(true);
    expect(restored.errors).toEqual([]);
  });

  it('detects a fully rewritten hash chain because the signed checkpoint lives outside the database', async () => {
    // Produce another audit entry after the checkpoint so the attacker also has to
    // recompute rows following the checkpointed anchor.
    const envRes = await ctx.request
      .post(`/organizations/${orgId}/environments`)
      .set('Authorization', `Bearer ${owner.token}`)
      .send({ name: 'Rewrite Target', slug: 'rewrite-target' });
    expect(envRes.status).toBe(201);

    const rowsRes = await ctx.pool.query<AuditRow>(
      'SELECT * FROM audit_logs WHERE seq >= $1 ORDER BY seq ASC',
      [checkpointSeq],
    );
    const rows = rowsRes.rows;
    expect(rows.length).toBeGreaterThanOrEqual(3);
    const saved = rows.map((row) => ({
      id: row.id,
      prev_hash: row.prev_hash,
      hash: row.hash,
      metadata: row.metadata as Record<string, unknown>,
    }));

    // Attacker rewrites the anchor row's payload and recomputes every hash/prev_hash
    // from the checkpointed row to the tip, making the hash chain internally consistent.
    let prevHash = rows[0]!.prev_hash!;
    for (let i = 0; i < rows.length; i += 1) {
      const row = rows[i]!;
      const metadata =
        i === 0
          ? { ...(saved[i]!.metadata ?? {}), rewritten: true }
          : (row.metadata as Record<string, unknown>);
      const newHash = computeAuditHash(prevHash, hashInputFromRow(row, { metadata }));
      await ctx.pool.query(
        'UPDATE audit_logs SET metadata = $1::jsonb, prev_hash = $2, hash = $3 WHERE id = $4',
        [JSON.stringify(metadata), prevHash, newHash, row.id],
      );
      prevHash = newHash;
    }

    const rewritten = await verifyAuditChain(ctx.pool, ctx.runtime.signing, ctx.config.checkpointDir);
    expect(rewritten.ok).toBe(false);
    expect(rewritten.errors).toHaveLength(1);
    expect(rewritten.errors[0]).toMatchObject({
      seq: checkpointSeq,
      reason: 'checkpoint_hash_mismatch',
    });
    expect(rewritten.checkpoint?.signatureValid).toBe(true);

    // Restore the original rows; verification succeeds again.
    for (const row of saved) {
      await ctx.pool.query(
        'UPDATE audit_logs SET metadata = $1::jsonb, prev_hash = $2, hash = $3 WHERE id = $4',
        [JSON.stringify(row.metadata), row.prev_hash, row.hash, row.id],
      );
    }
    const restored = await verifyAuditChain(ctx.pool, ctx.runtime.signing, ctx.config.checkpointDir);
    expect(restored.ok).toBe(true);
    expect(restored.errors).toEqual([]);
  });

  it('rejects tampered or missing checkpoint files', async () => {
    const latest = await readLatestCheckpoint(ctx.config.checkpointDir);
    expect(latest).toBeDefined();
    const cpSeq = latest!.seq;
    const cpPath = checkpointPath(ctx.config.checkpointDir, cpSeq);
    const originalRaw = await readFile(cpPath, 'utf8');
    const original = JSON.parse(originalRaw) as {
      seq: number;
      hash: string;
      createdAt: string;
      signature: string;
    };

    // Valid JWS signature, but the checkpoint content no longer matches its signed payload.
    await writeFile(
      cpPath,
      JSON.stringify({
        ...original,
        hash: `${original.hash[0] === 'a' ? 'b' : 'a'}${original.hash.slice(1)}`,
      }),
      'utf8',
    );
    const payloadTampered = await verifyAuditChain(
      ctx.pool,
      ctx.runtime.signing,
      ctx.config.checkpointDir,
    );
    expect(payloadTampered.ok).toBe(false);
    expect(payloadTampered.errors).toContainEqual(
      expect.objectContaining({ reason: 'checkpoint_signature_invalid', details: 'payload_mismatch' }),
    );

    // Corrupted signature bytes.
    await writeFile(
      cpPath,
      JSON.stringify({ ...original, signature: `${original.signature.slice(0, -4)}AAAA` }),
      'utf8',
    );
    const signatureTampered = await verifyAuditChain(
      ctx.pool,
      ctx.runtime.signing,
      ctx.config.checkpointDir,
    );
    expect(signatureTampered.ok).toBe(false);
    expect(signatureTampered.errors).toContainEqual(
      expect.objectContaining({ reason: 'checkpoint_signature_invalid', details: 'signature_invalid' }),
    );
    await writeFile(cpPath, originalRaw, 'utf8');

    // Missing checkpoints entirely.
    const files = await listCheckpointFiles(ctx.config.checkpointDir);
    const backupNames: Array<[string, string]> = [];
    for (const seq of files) {
      const file = checkpointPath(ctx.config.checkpointDir, seq);
      const backup = `${file}.bak`;
      await rename(file, backup);
      backupNames.push([backup, file]);
    }
    const missing = await verifyAuditChain(ctx.pool, ctx.runtime.signing, ctx.config.checkpointDir);
    expect(missing.ok).toBe(false);
    expect(missing.errors).toContainEqual(
      expect.objectContaining({ reason: 'checkpoint_missing', details: 'checkpoint_missing' }),
    );

    for (const [backup, file] of backupNames) await rename(backup, file);
    const restored = await verifyAuditChain(ctx.pool, ctx.runtime.signing, ctx.config.checkpointDir);
    expect(restored.ok).toBe(true);
    expect(restored.errors).toEqual([]);
  });

  it('backfills legacy rows that predate hash chaining under the advisory lock', async () => {
    const legacyId = randomUUID();
    const seqResult = await ctx.pool.query<{ seq: string }>(
      "SELECT nextval('audit_logs_seq_seq') AS seq",
    );
    const legacySeq = Number(seqResult.rows[0]!.seq);
    await ctx.pool.query(
      `INSERT INTO audit_logs
         (id, seq, org_id, actor_type, actor_id, action, resource_type, resource_id,
          metadata, ip, user_agent, created_at, prev_hash, hash)
       VALUES ($1, $2, $3, 'system', NULL, 'legacy.event', NULL, NULL, $4::jsonb,
               NULL, NULL, now(), NULL, NULL)`,
      [legacyId, legacySeq, orgId, JSON.stringify({ legacy: true, note: 'predates chaining' })],
    );

    const beforeBackfill = await verifyAuditChain(
      ctx.pool,
      ctx.runtime.signing,
      ctx.config.checkpointDir,
    );
    expect(beforeBackfill.ok).toBe(false);
    expect(beforeBackfill.errors).toContainEqual({ seq: legacySeq, reason: 'unhashed_row' });

    const firstRun = await ensureAuditChainReady(ctx.pool);
    expect(firstRun).toBe(1);
    const secondRun = await ensureAuditChainReady(ctx.pool);
    expect(secondRun).toBe(0);

    const afterBackfill = await verifyAuditChain(
      ctx.pool,
      ctx.runtime.signing,
      ctx.config.checkpointDir,
    );
    expect(afterBackfill.ok).toBe(true);
    expect(afterBackfill.errors).toEqual([]);

    const rowRes = await ctx.pool.query<AuditRow>('SELECT * FROM audit_logs WHERE id = $1', [legacyId]);
    const legacyRow = rowRes.rows[0]!;
    expect(legacyRow.prev_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(legacyRow.hash).toMatch(/^[0-9a-f]{64}$/);
    const expectedPrev = await ctx.pool.query<{ hash: string }>(
      'SELECT hash FROM audit_logs WHERE seq = $1',
      [legacySeq - 1],
    );
    expect(legacyRow.prev_hash).toBe(expectedPrev.rows[0]!.hash);
    expect(legacyRow.hash).toBe(
      computeAuditHash(expectedPrev.rows[0]!.hash, hashInputFromRow(legacyRow)),
    );

    // A fresh checkpoint anchors the backfilled legacy row.
    const cp = await ctx.request
      .post('/audit-logs/checkpoint')
      .set('Authorization', `Bearer ${owner.token}`);
    expect(cp.status).toBe(201);
    expect(cp.body.checkpoint).toMatchObject({ seq: legacySeq, hash: legacyRow.hash });

    const verify = await ctx.request
      .get('/audit-logs/verify')
      .set('Authorization', `Bearer ${owner.token}`);
    expect(verify.status).toBe(200);
    expect(verify.body.ok).toBe(true);
    expect(verify.body.checkpoint).toMatchObject({
      seq: legacySeq,
      hash: legacyRow.hash,
      signatureValid: true,
    });
  });
});
