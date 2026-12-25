import pg from 'pg';
const { Pool } = pg;
export function createPool(connectionString) {
  const pool = new Pool({
    connectionString,
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 5_000,
  });
  pool.on('error', (err) => {
    console.error('[sentinel-iam] idle postgres client error:', err.message);
  });
  return pool;
}
export async function withTransaction(pool, fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // ignore rollback failures; the original error is more useful
    }
    throw err;
  } finally {
    client.release();
  }
}
export function isPgError(err, code) {
  return typeof err === 'object' && err !== null && err.code === code;
}
