import { randomUUID } from 'node:crypto';
import { withTransaction } from '../db.js';
import { canonicalJson, normalizeJsonValue } from '../util/canonical-json.js';
import { sha256Hex } from '../util/crypto.js';
export const AUDIT_LOCK_KEY = 741_852_963;
export const GENESIS_HASH = '0'.repeat(64);
export function mapAuditRow(row) {
  return {
    id: row.id,
    seq: Number(row.seq),
    orgId: row.org_id,
    actorType: row.actor_type,
    actorId: row.actor_id,
    action: row.action,
    resourceType: row.resource_type,
    resourceId: row.resource_id,
    metadata: row.metadata ?? {},
    ip: row.ip,
    userAgent: row.user_agent,
    createdAt: new Date(row.created_at),
    prevHash: row.prev_hash ?? '',
    hash: row.hash ?? '',
  };
}
/**
 * Payload hashed for each audit row. Values are normalized the same way the database
 * stores them (JSON round-trip for JSONB, ISO-8601 UTC timestamp at millisecond precision).
 */
export function auditHashPayload(row) {
  return {
    seq: row.seq,
    org_id: row.orgId,
    actor_type: row.actorType,
    actor_id: row.actorId,
    action: row.action,
    resource_type: row.resourceType,
    resource_id: row.resourceId,
    metadata: normalizeJsonValue(row.metadata ?? {}),
    ip: row.ip,
    user_agent: row.userAgent,
    created_at: new Date(row.createdAt).toISOString(),
  };
}
export function computeAuditHash(prevHash, row) {
  return sha256Hex(`${prevHash}\n${canonicalJson(auditHashPayload(row))}`);
}
async function insertAuditRow(client, entry) {
  // The transaction-scoped advisory lock serializes chain writers across all app instances.
  await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_LOCK_KEY]);
  const last = await client.query('SELECT hash FROM audit_logs ORDER BY seq DESC LIMIT 1');
  const prevHash = last.rows[0]?.hash ?? GENESIS_HASH;
  const seqResult = await client.query("SELECT nextval('audit_logs_seq_seq') AS seq");
  const seq = Number(seqResult.rows[0]?.seq);
  const createdAt = entry.createdAt ?? new Date();
  const metadata = normalizeJsonValue(entry.metadata ?? {});
  const hashInput = {
    seq,
    orgId: entry.orgId ?? null,
    actorType: entry.actorType,
    actorId: entry.actorId ?? null,
    action: entry.action,
    resourceType: entry.resourceType ?? null,
    resourceId: entry.resourceId ?? null,
    metadata,
    ip: entry.ip ?? null,
    userAgent: entry.userAgent ?? null,
    createdAt,
  };
  const hash = computeAuditHash(prevHash, hashInput);
  const inserted = await client.query(
    `INSERT INTO audit_logs
       (id, seq, org_id, actor_type, actor_id, action, resource_type, resource_id,
        metadata, ip, user_agent, created_at, prev_hash, hash)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
     RETURNING *`,
    [
      randomUUID(),
      seq,
      hashInput.orgId,
      hashInput.actorType,
      hashInput.actorId,
      hashInput.action,
      hashInput.resourceType,
      hashInput.resourceId,
      JSON.stringify(metadata),
      hashInput.ip,
      hashInput.userAgent,
      createdAt.toISOString(),
      prevHash,
      hash,
    ],
  );
  const row = inserted.rows[0];
  if (!row) throw new Error('Audit insert returned no row');
  return mapAuditRow(row);
}
/**
 * Appends one audit event. When a client is supplied it MUST already be inside a
 * transaction; the caller's transaction then owns the write (and its audit lock).
 * Without a client a dedicated transaction is opened.
 */
export async function appendAudit(pool, entry, client) {
  if (client) return insertAuditRow(client, entry);
  return withTransaction(pool, (c) => insertAuditRow(c, entry));
}
/**
 * Backfills prev_hash/hash for rows that predate hash chaining (or were created by an
 * earlier version). Safe to call repeatedly; runs under the chain advisory lock before
 * the application starts serving requests.
 */
export async function ensureAuditChainReady(pool) {
  return withTransaction(pool, async (client) => {
    await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_LOCK_KEY]);
    const lastHashed = await client.query(
      'SELECT hash FROM audit_logs WHERE hash IS NOT NULL ORDER BY seq DESC LIMIT 1',
    );
    let prevHash = lastHashed.rows[0]?.hash ?? GENESIS_HASH;
    const pending = await client.query(
      'SELECT * FROM audit_logs WHERE hash IS NULL OR prev_hash IS NULL ORDER BY seq ASC',
    );
    let count = 0;
    for (const row of pending.rows) {
      const hashInput = {
        seq: Number(row.seq),
        orgId: row.org_id,
        actorType: row.actor_type,
        actorId: row.actor_id,
        action: row.action,
        resourceType: row.resource_type,
        resourceId: row.resource_id,
        metadata: row.metadata ?? {},
        ip: row.ip,
        userAgent: row.user_agent,
        createdAt: row.created_at,
      };
      const hash = computeAuditHash(prevHash, hashInput);
      await client.query('UPDATE audit_logs SET prev_hash = $1, hash = $2 WHERE id = $3', [
        prevHash,
        hash,
        row.id,
      ]);
      prevHash = hash;
      count += 1;
    }
    return count;
  });
}
