# ADR 0001 — TypeScript, ESM and the service stack

- **Status**: Accepted
- **Date**: 2026-12-25
- **Deciders**: Sentinel IAM maintainers

## Context

The syllabus starts in JavaScript and asks for a conversion to TypeScript after Stage 2. The
project needs a small, self-hostable service with strong typing across authentication,
authorization, gateway proxying and audit invariants, and must run on Node.js 22 with ES
modules. Docker Compose is the packaging and one-command start mechanism.

## Decision

- Implement the whole service directly in **TypeScript** (strict mode, `noUncheckedIndexedAccess`)
  with `"type": "module"` and `module`/`moduleResolution: NodeNext`; relative imports use `.js`
  extensions. This produces the same end state as converting after Stage 2 without maintaining
  a throwaway JavaScript implementation. The stages are still implemented and tested in order.
- Runtime libraries: **Express 5**, **`pg`** (raw SQL, explicit transactions), **`ioredis`**,
  **`jose`** (ES256/JWT/JWK), **`argon2`**, **`zod`** for validation, **`cookie-parser`**,
  **`@simplewebauthn/server`** for WebAuthn, **`dotenv`** for local configuration.
- Tests: **Vitest** with **supertest**, running against real PostgreSQL and Redis (no database
  mocks). Files run serially in a single fork because they share one schema and Redis database.
- Dev tooling: **`tsx`** for running TypeScript in development/CLI scripts, `tsc` for production
  builds to `dist/`.
- Deployment: multi-stage Dockerfile (`deps` → `build` → `runtime`) on `node:22-bookworm-slim`,
  runtime runs as the unprivileged `node` user, CMD runs idempotent migrations then the server.
  Docker Compose wires PostgreSQL 17, Redis 7, IAM and the Billing demo.

## Consequences

- Positive: one typed codebase, compile-time checks in CI, no runtime transpiler in production,
  raw SQL keeps permission queries and locking explicit and reviewable.
- Negative: more boilerplate than an ORM; the WebAuthn test helper needs a small CBOR encoder
  to build synthetic attestations/assertions; TypeScript 7 / Zod 4 APIs require care.
- Tests depend on real infrastructure; CI provisions PostgreSQL and Redis services and the
  README documents a dedicated test database and Redis DB index.
- `npm run build` output `dist/` and tests are excluded from the production image (`tests` in
  `.dockerignore`); migrations and `scripts/` are copied into the runtime image.

## Alternatives considered

- **Express + Prisma/Drizzle**: rejected to keep composite FKs, advisory locks, recursive CTE
  and transactional audit inserts visible and avoid migration-tool lock-in.
- **Fastify**: viable, but Express 5 has native async error propagation and matches the
  syllabus; no measurable need to switch.
- **Maintaining JS during Stages 1–2 and converting later**: doubles work and risks drift; the
  final artifact is TypeScript and tests prove each stage.
- **SQLite/in-memory fakes for tests**: would not exercise row locks, advisory locks, JSONB
  canonicalization or Redis Lua scripts.

## References

`package.json`, `tsconfig.json`, `vitest.config.ts`, `Dockerfile`, `docker-compose.yml`,
`.github/workflows/ci.yml`.
