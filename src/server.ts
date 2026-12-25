import 'dotenv/config';
import { loadConfig } from './config.js';
import { createRuntime } from './runtime.js';
import { createApp } from './app.js';

async function main(): Promise<void> {
  const config = loadConfig();
  const runtime = await createRuntime(config);
  const app = createApp(runtime);

  const server = app.listen(config.port, '0.0.0.0', () => {
    console.log(`[sentinel-iam] listening on port ${config.port}`);
  });

  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[sentinel-iam] received ${signal}, shutting down`);
    server.close(() => {
      void runtime.close().finally(() => process.exit(0));
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

main().catch((err) => {
  console.error('[sentinel-iam] failed to start:', err instanceof Error ? err.message : err);
  process.exit(1);
});
