import type { Pool } from 'pg';
import type { SigningKey } from '../keys.js';
import { computeAuditHash, GENESIS_HASH, mapAuditRow, type AuditRow } from './chain.js';
import { verifyLatestCheckpoint } from './checkpoint.js';

export interface AuditVerificationError {
  seq?: number;
  reason: string;
  details?: string;
}

export interface AuditVerificationResult {
  ok: boolean;
  checkedRows: number;
  chainHead: { seq: number; hash: string };
  checkpoint: {
    seq: number;
    hash: string;
    createdAt: string;
    signatureValid: boolean;
  } | null;
  errors: AuditVerificationError[];
}

export async function verifyAuditChain(
  pool: Pool,
  signing: SigningKey,
  checkpointDir: string,
): Promise<AuditVerificationResult> {
  const result = await pool.query<AuditRow>('SELECT * FROM audit_logs ORDER BY seq ASC');
  const rows = result.rows;
  const errors: AuditVerificationError[] = [];

  let expectedPrev = GENESIS_HASH;
  let lastSeq = 0;
  let lastHash = GENESIS_HASH;

  for (const raw of rows) {
    const record = mapAuditRow(raw);
    lastSeq = record.seq;
    lastHash = record.hash || lastHash;

    if (!raw.prev_hash || !raw.hash) {
      errors.push({ seq: record.seq, reason: 'unhashed_row' });
      continue;
    }

    const computed = computeAuditHash(raw.prev_hash, {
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
    });

    if (computed !== raw.hash) {
      errors.push({ seq: record.seq, reason: 'hash_mismatch' });
    }
    if (raw.prev_hash !== expectedPrev) {
      errors.push({
        seq: record.seq,
        reason: 'prev_hash_mismatch',
        details: `expected ${expectedPrev.slice(0, 12)}…, found ${raw.prev_hash.slice(0, 12)}…`,
      });
    }
    expectedPrev = raw.hash;
  }

  if (rows.length === 0) {
    lastSeq = 0;
    lastHash = GENESIS_HASH;
  }

  const checkpointVerification = await verifyLatestCheckpoint(signing, checkpointDir);
  let checkpointInfo: AuditVerificationResult['checkpoint'] = null;

  if (!checkpointVerification.present) {
    errors.push({ reason: 'checkpoint_missing', details: checkpointVerification.reason });
  } else if (!checkpointVerification.valid || !checkpointVerification.record) {
    errors.push({
      reason: 'checkpoint_signature_invalid',
      details: checkpointVerification.reason,
    });
  } else {
    const cp = checkpointVerification.record;
    checkpointInfo = {
      seq: cp.seq,
      hash: cp.hash,
      createdAt: cp.createdAt,
      signatureValid: true,
    };

    if (cp.seq > 0) {
      const anchor = rows.find((row) => Number(row.seq) === cp.seq);
      if (!anchor) {
        errors.push({
          seq: cp.seq,
          reason: 'checkpoint_row_missing',
          details: 'The checkpointed row is no longer present in audit_logs',
        });
      } else if (anchor.hash !== cp.hash) {
        errors.push({
          seq: cp.seq,
          reason: 'checkpoint_hash_mismatch',
          details: 'Stored row hash differs from the externally signed checkpoint',
        });
      }
    }
  }

  return {
    ok: errors.length === 0,
    checkedRows: rows.length,
    chainHead: { seq: lastSeq, hash: lastHash },
    checkpoint: checkpointInfo,
    errors,
  };
}
