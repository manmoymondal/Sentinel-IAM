# ADR 0001 — JavaScript, ESM and the service stack

- **Status**: Accepted (current phase; a TypeScript migration is planned later)
- **Date**: 2026-12-25
- **Deciders**: Sentinel IAM maintainers

## Context

The project was first implemented in TypeScript. The current phase is a plain JavaScript
implementation: the service should run directly on Node.js 22 with ES modules, require no
compile step, and still be packaged with Docker Compose for a one-command start. Later the
codebase will be converted back to TypeScript.

## Decision

- Implement the whole service in **plain JavaScript ESM** with `"type": "module"` and Node's
  native module resolution; relative imports use `.js` extensions. Those extensions map 1:1
  to files and remain valid if the code is later converted to TypeScript with NodeNext
  resolution.
- Run source directly: `node --watch src/server.js` in development and `node src/server.js`
  in production. There is no transpiler, bundler, or `dist/` build output. Tests and Zod
  schemas provide the safety net during this JavaScript phase.
- Runtime libraries: **Express 5**, **`pg`** (raw SQL, explicit transactions), **`ioredis`**,
  **`jose`** (ES256/JWT/JWK), **`argon2`**, **`zod`** for validation, **`cookie-parser`**,
  **`@simplewebauthn/server`** for WebAuthn, **`dotenv`** for local configuration.
- Tests: **Vitest** with **supertest**, running against real PostgreSQL and Redis (no database
  mocks). Files run serially in a single fork because they share one schema and Redis database.
- Deployment: multi-stage Dockerfile (`deps` → `runtime`) on `node:22-bookworm-slim`; the
  production image installs only production dependencies, runs as the unprivileged `node`
  user, and its CMD runs idempotent migrations then the server. Docker Compose wires
  PostgreSQL 17, Redis 7, IAM and the Billing demo.
- **Planned TypeScript migration**: add `tsconfig.json` and TypeScript/type packages, rename
  the `.js` modules to `.ts`, add types, and switch lifecycle scripts to `tsc`/`tsx` (or Node's
  type stripping). The runtime contracts, SQL, migrations, and HTTP behavior must not change.

## Consequences

- Positive: no build tooling in development or production, a simpler runtime image, and a
  codebase that matches the JavaScript-first phase of the syllabus. Raw SQL still keeps
  permission queries and locking explicit and reviewable.
- Negative: no compile-time type checking; mistakes in object shapes or function signatures
  are caught by Zod validation, tests, and review rather than a compiler. Converting to
  TypeScript later will touch every source and test file.
- Tests depend on real infrastructure; CI provisions PostgreSQL and Redis services and the
  README documents a dedicated test database and Redis DB index.
- Tests are excluded from the production image (`tests` in `.dockerignore`); `src/`,
  `migrations/` and `scripts/` are copied into the runtime image.

## Alternatives considered

- **TypeScript directly**: this was the original implementation; it was replaced for the
  current JavaScript phase. The migration path is intentionally cheap (`.js` extensions, ESM,
  JSDoc-friendly code) and is planned for later.
- **Express + Prisma/Drizzle**: rejected to keep composite FKs, advisory locks, recursive CTE
  and transactional audit inserts visible and avoid migration-tool lock-in.
- **Fastify**: viable, but Express 5 has native async error propagation and matches the
  syllabus; no measurable need to switch.
- **SQLite/in-memory fakes for tests**: would not exercise row locks, advisory locks, JSONB
  canonicalization or Redis Lua scripts.

## References

`package.json`, `vitest.config.js`, `Dockerfile`, `docker-compose.yml`,
`.github/workflows/ci.yml`.
