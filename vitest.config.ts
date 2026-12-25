import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    // All test files share one PostgreSQL schema and Redis database, so run them
    // serially in a single worker.
    fileParallelism: false,
    maxWorkers: 1,
    sequence: { concurrent: false },
    pool: 'forks',
    testTimeout: 30000,
    hookTimeout: 30000,
  },
});
