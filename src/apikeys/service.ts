import { randomBytes } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import { sha256Hex } from '../util/crypto.js';

export const API_KEY_SCOPES = ['billing:read', 'billing:write'] as const;
export type ApiKeyScope = (typeof API_KEY_SCOPES)[number];

export interface ApiKeyRow {
  id: string;
  org_id: string;
  resource_id: string | null;
  name: string;
  key_prefix: string;
  key_hash: string;
  scopes: string[];
  created_by: string | null;
  created_at: Date;
  expires_at: Date | null;
  revoked_at: Date | null;
  last_used_at: Date | null;
}

export function generateApiKey(): { fullKey: string; keyPrefix: string; keyHash: string } {
  const random = randomBytes(30).toString('base64url'); // 40 characters, 240 bits
  const keyPrefix = random.slice(0, 6);
  const fullKey = `sk_${random}`;
  return { fullKey, keyPrefix, keyHash: sha256Hex(fullKey) };
}

export function hashApiKey(fullKey: string): string {
  return sha256Hex(fullKey);
}

export async function findApiKeyByToken(pool: Pool, token: string): Promise<ApiKeyRow | undefined> {
  const result = await pool.query<ApiKeyRow>('SELECT * FROM api_keys WHERE key_hash = $1', [
    hashApiKey(token),
  ]);
  return result.rows[0];
}

export async function insertApiKey(
  client: PoolClient,
  input: {
    id: string;
    orgId: string;
    resourceId: string | null;
    name: string;
    keyPrefix: string;
    keyHash: string;
    scopes: string[];
    createdBy: string;
    expiresAt: Date | null;
  },
): Promise<ApiKeyRow> {
  const result = await client.query<ApiKeyRow>(
    `INSERT INTO api_keys (id, org_id, resource_id, name, key_prefix, key_hash, scopes, created_by, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
     RETURNING *`,
    [
      input.id,
      input.orgId,
      input.resourceId,
      input.name,
      input.keyPrefix,
      input.keyHash,
      input.scopes,
      input.createdBy,
      input.expiresAt,
    ],
  );
  return result.rows[0]!;
}

export function apiKeyJson(row: ApiKeyRow) {
  return {
    id: row.id,
    orgId: row.org_id,
    resourceId: row.resource_id,
    name: row.name,
    keyPrefix: row.key_prefix,
    scopes: row.scopes,
    createdAt: new Date(row.created_at).toISOString(),
    expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null,
    revokedAt: row.revoked_at ? new Date(row.revoked_at).toISOString() : null,
    lastUsedAt: row.last_used_at ? new Date(row.last_used_at).toISOString() : null,
  };
}
