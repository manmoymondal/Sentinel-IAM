import { Redis } from 'ioredis';
import { createPool } from './db.js';
import { loadKeyMaterial } from './keys.js';
import { ensureAuditChainReady } from './audit/chain.js';
import { ensureGenesisCheckpoint } from './audit/checkpoint.js';
export async function createRuntime(config) {
  const pool = createPool(config.databaseUrl);
  const redis = new Redis(config.redisUrl, {
    maxRetriesPerRequest: 3,
    enableReadyCheck: true,
    connectTimeout: 5_000,
  });
  try {
    await Promise.all([pool.query('SELECT 1'), redis.ping()]);
  } catch (err) {
    redis.disconnect();
    await pool.end().catch(() => undefined);
    throw err;
  }
  const keys = await loadKeyMaterial(config);
  const runtime = {
    config,
    pool,
    redis,
    signing: keys.signing,
    totpKey: keys.totpKey,
    async close() {
      redis.disconnect();
      await pool.end().catch(() => undefined);
    },
  };
  // Backfill any legacy audit rows before the chain-aware code serves traffic.
  await ensureAuditChainReady(pool);
  await ensureGenesisCheckpoint({ pool, config, signing: keys.signing });
  // Keep the Billing demo reachable on the configured private-network URL.
  await pool.query(
    `INSERT INTO gateway_services (slug, name, base_url)
     VALUES ('billing', 'Billing Service', $1)
     ON CONFLICT (slug) DO UPDATE SET base_url = EXCLUDED.base_url, updated_at = now()`,
    [config.billingServiceUrl],
  );
  return runtime;
}
