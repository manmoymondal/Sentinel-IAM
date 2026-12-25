import 'dotenv/config';
import { loadConfig } from '../config.js';
import { createRuntime } from '../runtime.js';
import { createCheckpoint } from '../audit/checkpoint.js';

async function main(): Promise<void> {
  const config = loadConfig();
  const runtime = await createRuntime(config);
  try {
    const checkpoint = await createCheckpoint({
      pool: runtime.pool,
      config: runtime.config,
      signing: runtime.signing,
    });
    console.log(
      `Checkpoint created: seq=${checkpoint.seq} hash=${checkpoint.hash.slice(0, 16)}… stored in ${config.checkpointDir}`,
    );
  } finally {
    await runtime.close();
  }
}

main().catch((err) => {
  console.error('[sentinel-iam] checkpoint failed:', err instanceof Error ? err.message : err);
  process.exit(1);
});
