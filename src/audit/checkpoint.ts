import { mkdir, readdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
import type { Pool } from 'pg';
import type { AppConfig } from '../config.js';
import type { SigningKey } from '../keys.js';
import { withTransaction } from '../db.js';
import { AUDIT_LOCK_KEY, GENESIS_HASH } from './chain.js';

export const CHECKPOINT_TYPE = 'sentinel-audit-checkpoint';

export interface CheckpointRecord {
  seq: number;
  hash: string;
  createdAt: string;
  signature: string;
}

export interface CheckpointDeps {
  pool: Pool;
  config: AppConfig;
  signing: SigningKey;
}

export interface CheckpointVerification {
  present: boolean;
  valid: boolean;
  record?: CheckpointRecord;
  reason?: string;
}

function checkpointFileName(seq: number): string {
  return `checkpoint-${String(seq).padStart(20, '0')}.json`;
}

export async function createCheckpoint(deps: CheckpointDeps): Promise<CheckpointRecord> {
  const { pool, config, signing } = deps;

  const head = await withTransaction(pool, async (client) => {
    await client.query('SELECT pg_advisory_xact_lock($1)', [AUDIT_LOCK_KEY]);
    const result = await client.query<{ seq: string; hash: string }>(
      'SELECT seq, hash FROM audit_logs ORDER BY seq DESC LIMIT 1',
    );
    const row = result.rows[0];
    return row ? { seq: Number(row.seq), hash: row.hash } : { seq: 0, hash: GENESIS_HASH };
  });

  const createdAt = new Date().toISOString();
  const signature = await new SignJWT({
    typ: CHECKPOINT_TYPE,
    seq: head.seq,
    hash: head.hash,
    createdAt,
  })
    .setProtectedHeader({ alg: 'ES256', kid: signing.kid })
    .setIssuedAt()
    .sign(signing.privateKey);

  const record: CheckpointRecord = {
    seq: head.seq,
    hash: head.hash,
    createdAt,
    signature,
  };

  await mkdir(config.checkpointDir, { recursive: true });
  const finalPath = path.join(config.checkpointDir, checkpointFileName(head.seq));
  const tmpPath = `${finalPath}.${randomBytes(6).toString('hex')}.tmp`;
  await writeFile(tmpPath, `${JSON.stringify(record, null, 2)}\n`, 'utf8');
  await rename(tmpPath, finalPath);
  return record;
}

export async function listCheckpointFiles(checkpointDir: string): Promise<number[]> {
  let entries: string[];
  try {
    entries = await readdir(checkpointDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw err;
  }
  const seqs: number[] = [];
  for (const entry of entries) {
    const match = /^checkpoint-(\d+)\.json$/.exec(entry);
    if (match) seqs.push(Number(match[1]));
  }
  return seqs.sort((a, b) => a - b);
}

export async function readCheckpoint(checkpointDir: string, seq: number): Promise<CheckpointRecord> {
  const raw = await readFile(path.join(checkpointDir, checkpointFileName(seq)), 'utf8');
  const parsed = JSON.parse(raw) as Partial<CheckpointRecord>;
  if (
    typeof parsed.seq !== 'number' ||
    typeof parsed.hash !== 'string' ||
    typeof parsed.createdAt !== 'string' ||
    typeof parsed.signature !== 'string'
  ) {
    throw new Error('Malformed checkpoint file');
  }
  return parsed as CheckpointRecord;
}

export async function readLatestCheckpoint(
  checkpointDir: string,
): Promise<{ record: CheckpointRecord; seq: number } | undefined> {
  const seqs = await listCheckpointFiles(checkpointDir);
  const latest = seqs.at(-1);
  if (latest === undefined) return undefined;
  return { record: await readCheckpoint(checkpointDir, latest), seq: latest };
}

export async function verifyCheckpointRecord(
  record: CheckpointRecord,
  signing: SigningKey,
): Promise<CheckpointVerification> {
  try {
    const { payload, protectedHeader } = await jwtVerify(record.signature, signing.publicKey, {
      algorithms: ['ES256'],
    });
    if (protectedHeader.kid !== signing.kid) return { present: true, valid: false, reason: 'kid_mismatch' };
    if (
      payload.typ !== CHECKPOINT_TYPE ||
      payload.seq !== record.seq ||
      payload.hash !== record.hash ||
      payload.createdAt !== record.createdAt
    ) {
      return { present: true, valid: false, reason: 'payload_mismatch' };
    }
    return { present: true, valid: true, record };
  } catch {
    return { present: true, valid: false, reason: 'signature_invalid' };
  }
}

export async function verifyLatestCheckpoint(signing: SigningKey, checkpointDir: string): Promise<CheckpointVerification> {
  let latest: { record: CheckpointRecord; seq: number } | undefined;
  try {
    latest = await readLatestCheckpoint(checkpointDir);
  } catch {
    return { present: true, valid: false, reason: 'checkpoint_unreadable' };
  }
  if (!latest) return { present: false, valid: false, reason: 'checkpoint_missing' };
  const result = await verifyCheckpointRecord(latest.record, signing);
  if (result.valid && result.record && result.record.seq !== latest.seq) {
    return { present: true, valid: false, reason: 'file_seq_mismatch' };
  }
  return result;
}

/**
 * Only ever called on an empty audit log with no stored checkpoint: establishes the
 * genesis checkpoint safely. Never creates a checkpoint over existing rows.
 */
export async function ensureGenesisCheckpoint(deps: CheckpointDeps): Promise<void> {
  const existing = await listCheckpointFiles(deps.config.checkpointDir);
  if (existing.length > 0) return;
  const count = await deps.pool.query<{ count: string }>('SELECT count(*)::text AS count FROM audit_logs');
  if (Number(count.rows[0]?.count ?? 0) === 0) {
    await createCheckpoint(deps);
  }
}
