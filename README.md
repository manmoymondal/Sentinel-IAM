# Sentinel IAM

A self-hosted security service that signs users in, decides what they are allowed to do,
guards programmatic API calls, and keeps a tamper-evident audit trail. It is built in
TypeScript (Node.js 22, ESM) with PostgreSQL, Redis, Express 5 and `jose`, packaged with
Docker Compose, and comes with a small demo **Billing** service behind its gateway.

Sentinel IAM is a study/reference implementation of six stages:

1. **Foundation & signed tokens** — Argon2id, Redis-backed login throttling, ES256 access tokens, public JWKS.
2. **Sessions & refresh tokens** — opaque single-use refresh tokens (hash stored), rotation, reuse detection, session revocation.
3. **Multi-tenant RBAC tree** — Organizations → Environments → Projects, roles on any node, recursive permission query, deny-by-default.
4. **Passkeys & step-up** — WebAuthn registration/login, TOTP with encrypted secrets and replay rejection, `amr`/`auth_time`, 5-minute step-up for risky actions.
5. **API keys & gateway** — hashed scoped keys, allowlisted upstreams, signed short-lived identity header, atomic Lua sliding-window rate limit, private Billing service that verifies identities.
6. **Tamper-evident audit** — hash-chained audit rows, advisory-locked appends, externally stored signed checkpoints, `GET /audit-logs/verify`.

## Architecture

```mermaid
flowchart LR
  subgraph Clients
    Browser[Browser / SPA]
    Program[Program with API key]
  end

  subgraph IAM["Sentinel IAM (single Node.js service)"]
    Auth["Auth routes<br/>passwords · refresh · passkeys · TOTP · step-up"]
    Authz["RBAC tree<br/>Owner · Admin · Developer · Auditor"]
    Keys["API key management"]
    Gateway["/gateway/:service/*<br/>key + scope check · Lua rate limit<br/>strip X-Sentinel-* · sign identity"]
    Audit["Audit chain + checkpoints<br/>advisory lock · canonical JSON · ES256 JWS"]
  end

  subgraph PrivateNetwork["Private Docker network"]
    Billing["Billing demo service<br/>verifies signed identity via JWKS"]
  end

  PG[(PostgreSQL)]
  Redis[(Redis)]

  Browser -->|"Bearer access token / HttpOnly refresh cookie"| Auth
  Browser --> Authz
  Browser --> Keys
  Program -->|"Bearer sk_… or X-API-Key"| Gateway
  Gateway -->|"X-Sentinel-Identity JWT (30 s)"| Billing
  Billing -.->|"GET /.well-known/jwks.json"| IAM
  Auth --> PG
  Auth --> Redis
  Authz --> PG
  Keys --> PG
  Gateway --> PG
  Gateway --> Redis
  Audit --> PG
  Auth --> Audit
  Authz --> Audit
  Keys --> Audit
  Gateway --> Audit
```

See [`docs/sequence-diagrams.md`](docs/sequence-diagrams.md) for registration/login, refresh
rotation and reuse, passkeys/step-up, gateway calls and audit verification flows.

## Quick start (fresh clone, one command)

Requirements: Docker with the Compose v2 plugin. Nothing else needs to be installed.

```bash
git clone <your-repo-url> sentinel-iam
cd sentinel-iam
docker compose up --build -d
docker compose ps                       # wait for iam and billing to report healthy
curl http://localhost:3000/health       # {"status":"ok","postgres":"ok","redis":"ok"}
docker compose exec iam npm run demo    # optional end-to-end demo
```

What happens on first start:

- PostgreSQL applies `migrations/001`–`006`.
- IAM generates an ES256 signing key pair at `/app/data/keys/signing-key.json` (`0600`) and a
  32-byte TOTP encryption key at `/app/data/keys/totp-encryption.key`, and writes the genesis
  signed audit checkpoint to `/app/data/checkpoints/`.
- Billing starts on the `billing-internal` network only (it publishes **no** host port) and
  reads the IAM JWKS over that network.
- IAM is published at <http://localhost:3000>. Billing is only reachable through `/gateway/billing/*`.

State lives in named volumes (`postgres-data`, `sentinel-data`). `docker compose down` keeps
them; `docker compose down -v` deletes everything (database, keys, checkpoints).

> The Compose defaults run IAM over plain HTTP for local use (`COOKIE_SECURE=false`,
> `WEBAUTHN_ORIGIN=http://localhost:3000`). For any real deployment put IAM behind TLS, set
> `COOKIE_SECURE=true`, `COOKIE_SAME_SITE=lax` or `strict`, and matching `WEBAUTHN_ORIGIN` /
> `WEBAUTHN_RP_ID`. Override `POSTGRES_PASSWORD` via the environment or a local `.env`; never
> reuse the demo defaults in production.

### Try it by hand

```bash
# Register and log in (refresh cookie saved to cookies.txt)
curl -s -X POST localhost:3000/auth/register -H 'content-type: application/json' \
  -d '{"email":"alice@example.com","password":"Correct-Horse-1!","displayName":"Alice"}'
curl -s -c cookies.txt -X POST localhost:3000/auth/login -H 'content-type: application/json' \
  -d '{"email":"alice@example.com","password":"Correct-Horse-1!"}' | tee login.json
TOKEN=$(node -e "console.log(JSON.parse(require('fs').readFileSync('login.json')).accessToken)")

# Public keys
curl -s localhost:3000/.well-known/jwks.json

# List sessions
curl -s localhost:3000/auth/sessions -H "authorization: Bearer $TOKEN"
```

Use `scripts/demo.mjs` (below) for the full organisations → API key → Billing → audit → step-up flow.

## Local development (without Docker for the app)

Requirements: Node.js 22+, npm, and PostgreSQL + Redis. The easiest way to get the databases is
Compose (they are published on loopback only):

```bash
cp .env.example .env
docker compose up -d postgres redis
npm ci
npm run migrate
npm run dev            # IAM on http://localhost:3000 (tsx watch)
npm run dev:billing    # Billing on http://localhost:4001 (separate terminal)
```

Billing reads `JWKS_URL` from `.env` (`http://localhost:3000/.well-known/jwks.json`). IAM seeds
its `gateway_services` row for `billing` from `BILLING_SERVICE_URL` on every start.

### Tests

Tests need a **dedicated** PostgreSQL database and Redis database: the suite runs migrations,
truncates all application tables, flushes the selected Redis DB and deletes its temporary
checkpoint/signing directories. Never point `npm test` at data you care about.

```bash
# Example with the Compose databases (published on 127.0.0.1)
docker compose exec postgres createdb -U sentinel sentinel_test
DATABASE_URL=postgres://sentinel:sentinel@localhost:5432/sentinel_test \
REDIS_URL=redis://localhost:6379/1 \
npm test
```

The suite runs files serially in a single worker (shared DB/Redis). Current coverage is 40
tests in 6 files, one per stage:

| File | Focus |
| --- | --- |
| `tests/stage1-foundation.test.ts` | Health, registration validation + Argon2id, ES256/JWKS, expired/altered/wrong-key tokens, `verify-token.mjs`, login throttling |
| `tests/stage2-sessions.test.ts` | Cookie flags + hashed refresh tokens, transactional rotation, two-tab concurrency (409), reuse revokes the family, session revoke/logout blocklist, expired refresh |
| `tests/stage3-authz.test.ts` | Resource tree, composite FKs, deny-by-default, Developer can edit Staging but not Production, cross-org isolation, role/member audits, root-owner protection against both member removal and role revocation, Auditor vs Developer access |
| `tests/stage4-stepup-passkeys.test.ts` | Encrypted TOTP secret, code reuse rejection, step-up 403 → reverify → 200 for Production delete, synthetic WebAuthn authenticator: single-use challenges, origin/RP checks, sign-count regression |
| `tests/stage5-gateway.test.ts` | API key hashing/prefix/one-time display, gateway proxying with signed identity, fake `X-Sentinel-*` stripped, wrong scopes, revoked/expired keys, unsafe paths, Lua sliding-window limit, blocked-request audits, Billing JWT verification (signature/iss/aud/exp/use) |
| `tests/stage6-audit-chain.test.ts` | Genesis + signed checkpoints, changed row, deleted row, deleted checkpoint anchor, fully rewritten chain detected via external checkpoint, tampered/missing checkpoint files, legacy-row backfill under advisory lock |

Other scripts:

```bash
npm run typecheck                 # tsc --noEmit
npm run build                     # compile to dist/
npm run start                     # node dist/server.js
npm run start:billing             # node dist/billing-server.js
npm run audit:checkpoint       # create a signed checkpoint from src/ (local dev via tsx)
npm run audit:checkpoint:prod  # same using compiled dist/ (works in the runtime Docker image)
npm run verify:token -- <jwt> <jwks-url-or-file> [issuer] [audience]
npm run demo                      # end-to-end demo against BASE_URL (default http://localhost:3000)
```

`npm run verify:token -- "$TOKEN" http://localhost:3000/.well-known/jwks.json` verifies an
access token using **only** the public JWKS. It prints the decoded claims and exits non-zero on
failure.

## Configuration

All settings are environment variables; defaults are in `src/config.ts` and a template is in
`.env.example`.

| Variable | Default | Purpose |
| --- | --- | --- |
| `NODE_ENV` | `development` | `production` makes `COOKIE_SECURE` default to `true` |
| `PORT` | `3000` | IAM HTTP port |
| `DATABASE_URL` | `postgres://sentinel:sentinel@localhost:5432/sentinel` | PostgreSQL connection string |
| `REDIS_URL` | `redis://localhost:6379` | Redis connection string |
| `ISSUER` | `sentinel-iam` | `iss` claim for access and gateway identity tokens |
| `API_AUDIENCE` | `sentinel-api` | `aud` claim for access tokens |
| `ACCESS_TOKEN_TTL_SEC` | `900` | Access token lifetime (15 minutes) |
| `REFRESH_TOKEN_TTL_SEC` | `2592000` | Refresh token / session lifetime (30 days) |
| `REFRESH_CONCURRENCY_WINDOW_MS` | `100` | Window after rotation in which a concurrent duplicate refresh gets `409 refresh_in_progress` instead of family revocation |
| `STEP_UP_MAX_AGE_SEC` | `300` | Maximum age of `auth_time` for risky actions (5 minutes) |
| `COOKIE_SECURE` | `true` in production, else `false` | `Secure` flag on the refresh cookie |
| `COOKIE_SAME_SITE` | `strict` | `strict`, `lax` or `none` |
| `REFRESH_COOKIE_NAME` | `sentinel_rt` | Refresh cookie name |
| `REFRESH_COOKIE_PATH` | `/auth` | Refresh cookie path |
| `LOGIN_MAX_FAILURES` | `5` | Failed password/TOTP attempts allowed per email per window (step-up failures are keyed per user) |
| `LOGIN_FAILURE_WINDOW_SEC` | `900` | Failed-login window / lockout TTL |
| `DATA_DIR` | `./data` | Base directory for generated keys and checkpoints |
| `SIGNING_KEYS_DIR` | `$DATA_DIR/keys` | ES256 key storage (`signing-key.json`, `0600`) and generated TOTP key |
| `CHECKPOINT_DIR` | `$DATA_DIR/checkpoints` | Signed audit checkpoints (outside PostgreSQL) |
| `TOTP_ENCRYPTION_KEY` | generated | Optional 32-byte base64/hex key for AES-256-GCM TOTP secret encryption |
| `TOTP_ISSUER` | `Sentinel IAM` | Label in `otpauth://` URLs |
| `WEBAUTHN_RP_ID` | `localhost` | WebAuthn Relying Party ID |
| `WEBAUTHN_RP_NAME` | `Sentinel IAM` | WebAuthn Relying Party display name |
| `WEBAUTHN_ORIGIN` | `http://localhost:3000` | Expected browser origin for WebAuthn ceremonies |
| `GATEWAY_RATE_LIMIT_MAX` | `60` | Requests per API key per sliding window |
| `GATEWAY_RATE_LIMIT_WINDOW_MS` | `60000` | Sliding-window duration |
| `GATEWAY_IDENTITY_TTL_SEC` | `30` | Lifetime of the signed `X-Sentinel-Identity` forwarded to upstreams |
| `BILLING_SERVICE_URL` | `http://billing:4001` | Upstream URL seeded for the `billing` gateway service on start |
| `BILLING_PORT` | `4001` | Port the Billing service listens on |
| `JWKS_URL` | `http://localhost:3000/.well-known/jwks.json` | JWKS location used by Billing |
| `CORS_ORIGINS` | empty | Comma-separated browser origins allowed to make CORS requests; empty disables CORS headers |
| `TRUST_PROXY` | `false` | Set `true` only behind a trusted reverse proxy (affects `req.ip`/`X-Forwarded-For`) |

Generated secrets (`data/`), `.env*` (except `.env.example`), checkpoints, logs and test
artifacts are git-ignored. In Docker, all state lives in the `sentinel-data` volume.

## Roles and permissions

Roles are assigned to a **member on a resource node** (Organization, Environment or
Project). Permissions are inherited down the tree: a role on an organization applies to all
descendants, and a role on Staging applies to Staging and its projects but not Production.
The permission check walks ancestors with `WITH RECURSIVE` in `src/authz/service.ts`:
it starts at the requested resource, walks `parent_id` up to the organization root, and
collects the caller's roles on any node in that path within the same `org_id`.

| Permission | Owner | Admin | Developer | Auditor |
| --- | :-: | :-: | :-: | :-: |
| `org:read` | ✓ | ✓ | ✓ | ✓ |
| `org:update` | ✓ | ✓ | | |
| `org:delete` | ✓ | | | |
| `member:read` | ✓ | ✓ | | ✓ |
| `member:manage` | ✓ | ✓ | | |
| `role:manage` | ✓ | ✓ | | |
| `resource:read` | ✓ | ✓ | ✓ | ✓ |
| `resource:create` | ✓ | ✓ | ✓ | |
| `resource:update` | ✓ | ✓ | ✓ | |
| `resource:delete` | ✓ | ✓ | ✓ | |
| `apikey:read` | ✓ | ✓ | ✓ | ✓ |
| `apikey:create` | ✓ | ✓ | ✓ | |
| `apikey:revoke` | ✓ | ✓ | ✓ | |
| `audit:read` | ✓ | ✓ | | ✓ |
| `audit:verify` | ✓ | ✓ | | ✓ |
| `audit:checkpoint` | ✓ | ✓ | | |

The organization root resource has the same UUID as the organization. Organization routes
check permissions against the root; resource routes resolve the target resource and apply a
deny-by-default check. Members without any relevant role get `403`, and missing/unresolvable
permission targets are denied unless the route explicitly returns `404`. Composite
`(org_id, id)` foreign keys make cross-tenant parent/role links impossible at the database
level as well. An organization always keeps at least one owner on its root: removing the final
root owner as a member or revoking that role assignment returns `409 last_owner` (`owner` on a
subtree does not count). Deleting a Production environment/project additionally requires fresh
step-up (`auth_time` within 5 minutes).

## API reference

All bodies are JSON. Errors use `{ "error": "code", "message": "…" }` (validation errors add
`issues`). Tokens are sent as `Authorization: Bearer <accessToken>`; refresh uses the
HttpOnly cookie. Body limit is 100 kB.

### Public

| Method & path | Description |
| --- | --- |
| `GET /` | Service metadata and links |
| `GET /health` | `200 {status:"ok",postgres:"ok",redis:"ok"}`, or `503` degraded |
| `GET /.well-known/jwks.json` | Public ES256 JWK set with `kid`, `alg`, `use`; cacheable for 300 s |

### Authentication (`/auth`)

| Method & path | Auth | Description |
| --- | --- | --- |
| `POST /auth/register` | — | `{email, password (12–128), displayName?}` → `201 {user}`. Argon2id (19 MiB, t=2, p=1); duplicate email → `409 email_taken`. |
| `POST /auth/login` | — | `{email, password, totpCode?}` → `200 {accessToken, tokenType, expiresIn, authTime, amr, sessionId, user}` + refresh cookie. TOTP-enabled accounts need `totpCode` or get `401 totp_required`. Failed attempts are limited per email → `429 too_many_attempts` with `Retry-After`. |
| `POST /auth/refresh` | refresh cookie | Rotates the refresh token atomically, returns a fresh access token and sets a new cookie. Concurrent tab race → `409 refresh_in_progress`; stale replay → `401 refresh_token_reuse` and the whole family is revoked. |
| `POST /auth/logout` | access | Revokes the current session, blocks its access tokens, clears the cookie. |
| `GET /auth/sessions` | access | Lists the caller's sessions with `current`, `amr`, `authTime`, `revokedAt`, `revokedReason`, IP/UA. |
| `DELETE /auth/sessions/:sessionId` | access | Revokes one of **the caller's** sessions and its token family; blocklists its access tokens. Foreign session → `404`. |
| `POST /auth/step-up` | access | `{password}` or `{totpCode}` when TOTP is enabled. Updates `sessions.auth_time`/`amr`, returns a fresh access token. Failures share a per-user limiter. |
| `POST /auth/totp/setup` | access | Creates a pending TOTP secret; returns `{secret, otpauthUrl}`. Secret is stored AES-256-GCM-encrypted (`v1.<iv>.<tag>.<ciphertext>`). `409` if already enabled. |
| `POST /auth/totp/enable` | access | `{code}` (RFC 6238, 6 digits, 30 s, ±1 step) → enables TOTP and records the used step. |
| `POST /auth/totp/disable` | access | `{code}` fresh unused code → verifies and deletes the TOTP record. |

### Passkeys (`/auth/passkeys`)

| Method & path | Auth | Description |
| --- | --- | --- |
| `POST /auth/passkeys/register/options` | access | Generates registration options; challenge stored in Redis under `webauthn:reg:<userId>:<challenge>` for 300 s. |
| `POST /auth/passkeys/register/verify` | access | `{credential, name?}`. Challenge is consumed with `GETDEL` before verification (single-use even on failure). Verifies origin, RP ID, user verification; stores credential public key (COSE bytes), credential ID, counter, transports, backup state. |
| `POST /auth/passkeys/login/options` | — | `{email}` → authentication options with allowCredentials (empty for unknown accounts to avoid account enumeration). Challenge stored under `webauthn:login:<challenge>` with `{userId}` for 300 s. |
| `POST /auth/passkeys/login/verify` | — | `{email, credential}`. Single-use challenge, origin/RP/user-verification checks, sign-count must increase when either stored or presented counter is non-zero (regression → `401 sign_count_regression` + `auth.passkey_sign_count_rejected` audit). On success creates a session with `amr: ["passkey"]`. |

### Organizations, resources, members and roles

| Method & path | Permission | Description |
| --- | --- | --- |
| `POST /organizations` | authenticated | `{name, slug?}` → creates org + root resource + owner membership + `owner` role. `201`. |
| `GET /organizations` | authenticated | Organizations the caller is a member of. |
| `GET /organizations/:orgId` | `org:read` on root | Organization details. |
| `PATCH /organizations/:orgId` | `org:update` on root | Update `name`/`slug`. |
| `POST /organizations/:orgId/environments` | `resource:create` on root | `{name, slug?, isProduction?}` → Environment resource. |
| `POST /environments/:environmentId/projects` | `resource:create` on env | `{name, slug?}` → Project resource; inherits `isProduction` from the environment. |
| `GET /organizations/:orgId/resources` | org member + per-resource `resource:read` | Lists only resources visible to the caller (tree, resource id, isProduction). |
| `PATCH /resources/:resourceId` | `resource:update` on resource | Update `name`/`slug` (organization root also syncs `organizations`). |
| `DELETE /resources/:resourceId` | `resource:delete` + fresh step-up if Production | Deletes a subtree; organizations cannot be deleted here. Audits `resource.deleted` or `resource.deleted_production`. |
| `GET /organizations/:orgId/members` | `member:read` | List members with user email/display name. |
| `POST /organizations/:orgId/members` | `member:manage` on root, plus `role:manage` on `resourceId` if `role` is given | `{email, role?, resourceId?}` adds an existing user to the org and optionally assigns a role. |
| `DELETE /organizations/:orgId/members/:memberId` | `member:manage` | Removes member and all role assignments; `409 last_owner` if this would remove the final owner of the organization root. |
| `GET /organizations/:orgId/role-assignments` | `member:read` | List role assignments. |
| `POST /organizations/:orgId/role-assignments` | `role:manage` on root | `{email or userId, role, resourceId?}` assigns role to an existing member; duplicate → `409`. |
| `DELETE /role-assignments/:assignmentId` | `role:manage` on the assignment's resource | Revoke a role; `409 last_owner` if this would remove the final owner role on the organization root. |
| `GET /organizations/:orgId/audit-logs` | `audit:read` on root | Newest-first audit entries; `?limit=1..500&beforeSeq=<seq>` cursor paging. |

### API keys (`/organizations/:orgId/api-keys`)

| Method & path | Permission | Description |
| --- | --- | --- |
| `POST /organizations/:orgId/api-keys` | `apikey:create` on org root or `resourceId` | `{name, scopes[], expiresAt?, resourceId?}` → `201 {apiKey, key, notice}`. `key` is shown **once**; only SHA-256 hash and first 6 random characters (`keyPrefix`) are stored. Scopes match `service:read|write` (for Billing: `billing:read`, `billing:write`). `expiresAt` must be in the future. |
| `GET /organizations/:orgId/api-keys` | `apikey:read` on root | Metadata only; never key material or hashes. |
| `DELETE /organizations/:orgId/api-keys/:keyId` | `apikey:revoke` on the key's resource/root | Sets `revokedAt`; further gateway use returns `401 api_key_revoked`. |

### Gateway (`/gateway/:service/*`)

Reached with `Authorization: Bearer sk_…` or `X-API-Key: sk_…`. The gateway:

1. Rejects unsafe paths (encoded `.`/`..`, slashes in a segment) and unregistered services.
2. Looks up the key by SHA-256 hash; checks revocation, expiry and required scope
   (`<service>:read` for GET/HEAD, `<service>:write` otherwise).
3. Applies an atomic Redis sorted-set sliding-window limit per API key (Lua script) and
   returns `429 rate_limited` + `Retry-After` when exceeded.
4. Copies allowed request headers, **strips every incoming `X-Sentinel-*`, `X-Forwarded-*`,
   `Forwarded`, `Authorization`, `X-API-Key`, `Cookie` and hop-by-hop header**, and adds a
   freshly signed `X-Sentinel-Identity` JWT (ES256, 30 s TTL, `iss=sentinel-iam`,
   `aud=<service>`, `token_use=gateway_identity`, claims `org_id`, `key_id`, `key_prefix`,
   `resource_id`, `scopes`).
5. Proxies the raw stream to the registered upstream (10 s timeout; upstream errors → `502`).
6. Writes a `gateway.request_blocked` audit entry (reason, method, path, key prefix, org where
   known) for every rejection; raw keys and hashes are never logged.

### Audit (`/audit-logs`)

| Method & path | Permission | Description |
| --- | --- | --- |
| `GET /audit-logs/verify?orgId=…` | `audit:verify`; if `orgId` given, on that org root | Verifies the hash chain and latest signed checkpoint. Returns `200 {ok, checkedRows, chainHead, checkpoint, errors}` even when `ok:false` — inspect `ok`/`errors`. Without `orgId`, the caller must hold an `audit:verify` role in any organization. |
| `POST /audit-logs/checkpoint?orgId=…` | `audit:checkpoint` (owner/admin) | Creates a new signed checkpoint at the chain head, stores `checkpoint-<20-digit-seq>.json` in `CHECKPOINT_DIR`, and audits `audit.checkpoint_created`. Without `orgId`, any owner/admin role suffices. |

## JWT and API key formats

**Access token** (ES256, header `{alg:"ES256", kid:"k-…", typ:"JWT"}`):

| Claim | Meaning |
| --- | --- |
| `iss` | `ISSUER` (default `sentinel-iam`) |
| `aud` | `API_AUDIENCE` (default `sentinel-api`) |
| `sub` | user UUID |
| `sid` | session UUID (checked against Redis blocklist on every request) |
| `amr` | authentication methods: `pwd`, `otp`, `passkey` (sorted/deduplicated on step-up) |
| `auth_time` | epoch seconds when the user last verified; drives step-up freshness |
| `jti` | random UUID |
| `iat`, `exp` | `exp - iat = ACCESS_TOKEN_TTL_SEC` (900 s default) |

**Gateway identity token**: same signing key and JWKS; header `kid`; `iss=sentinel-iam`,
`aud=<service slug>`, `sub=<api key id>`, `jti`, `iat`, `exp`, plus `token_use:"gateway_identity"`,
`org_id`, `key_id`, `key_prefix`, `resource_id`, `scopes`. It is only valid for the target
service's audience, for `GATEWAY_IDENTITY_TTL_SEC` (30 s), and only when presented as
`X-Sentinel-Identity`.

**API keys** are `sk_` + 40 base64url characters from 30 random bytes (240 bits). The first six
random characters after `sk_` are stored as `key_prefix` for display; the SHA-256 hex of the
full key is stored as `key_hash`.

**Passwords** are hashed with Argon2id (`memoryCost=19456` KiB, `timeCost=2`, `parallelism=1`).
A dummy hash is verified for unknown emails to reduce timing differences. Passwords and
tokens are never written to logs or audit metadata.

**Refresh tokens** are 32 random bytes (base64url) sent only as an HttpOnly, `SameSite=Strict`,
path-scoped cookie (`Secure` when `COOKIE_SECURE=true`). Only SHA-256 hashes are stored. Each
rotation inserts a child token and marks the old one used + `replaced_by_id` in one
transaction with `SELECT … FOR UPDATE` on the token and session rows.

## Audit chain and checkpoints

Audited business mutations that change sessions, organizations, members, roles, resources or
API keys insert their audit row inside the same database transaction as the change. A few
standalone events (TOTP setup/enable/disable, passkey registration, blocked gateway requests)
enter through `appendAudit` in their own transaction. Every append runs under a transaction-scoped
PostgreSQL advisory lock (`pg_advisory_xact_lock(741852963)`), so concurrent writers cannot fork
the chain:

- `seq` comes from `audit_logs_seq_seq`, monotonically increasing across all organizations.
- `prev_hash` is the previous row's `hash` (or 64 zeros for the first row).
- `hash = sha256(prev_hash + "\n" + canonical_json(payload))` where `payload` contains `seq`,
  `org_id`, `actor_type`, `actor_id`, `action`, `resource_type`, `resource_id`, `metadata`
  (JSON-round-tripped), `ip`, `user_agent`, and `created_at` (ISO-8601 UTC with milliseconds,
  exactly as PostgreSQL returns it).
- Canonical JSON sorts object keys recursively; arrays keep their order.

**Checkpoints** are signed JWS (ES256, `kid`) payloads `{typ:"sentinel-audit-checkpoint", seq,
hash, createdAt}` stored as `CHECKPOINT_DIR/checkpoint-<20-digit-seq>.json` — outside the
database. A genesis checkpoint over `{seq:0, hash:"000…0"}` is created on first start over an
empty log. Checkpoints are prefix anchors: newer audit rows after a checkpoint are fine.

`GET /audit-logs/verify` walks every row, recomputes hashes, checks `prev_hash` linkage, then
verifies the latest checkpoint file's signature, key id, payload consistency, that the
checkpointed row still exists, and that its stored hash equals the signed hash. Possible errors:
`unhashed_row`, `hash_mismatch`, `prev_hash_mismatch`, `checkpoint_missing`,
`checkpoint_signature_invalid`, `checkpoint_row_missing`, `checkpoint_hash_mismatch`.
An attacker with database write access can rewrite rows and recompute the entire chain, but
cannot forge the externally stored signed checkpoint; changing or deleting the checkpoint file
is detected by signature verification.

### Upgrading with existing audit rows

Migration `006` adds `seq` (backfilled in `(created_at, id)` order), `prev_hash` and `hash`
(nullable). Startup `ensureAuditChainReady()` takes the advisory lock and backfills hashes for
any unhashed rows before serving; `ensureGenesisCheckpoint()` only creates the genesis file
for an empty log. When upgrading an existing database that already has audit rows:

1. Stop old IAM writers before starting the new version so they cannot insert without hashes.
2. Start IAM (it migrates and backfills), then immediately create a checkpoint — either
   `docker compose exec iam npm run audit:checkpoint:prod` (or
   `docker compose exec iam node dist/cli/checkpoint.js`), `npm run audit:checkpoint` for a
   local source checkout, or `POST /audit-logs/checkpoint` as an owner/admin. (The runtime
   image contains only production dependencies and compiled `dist/`, so use the `:prod`/node
   form rather than the `tsx`-based `npm run audit:checkpoint` inside the container.)
3. Run `GET /audit-logs/verify` and confirm `ok:true`.

If the process crashes mid-backfill, it is idempotent and safe to restart. See
[`docs/audit-chain-migration.md`](docs/audit-chain-migration.md) for the full plan and its
trust assumptions.

## Security summary

- **Authentication**: Argon2id + timing-resistant unknown-email path, Redis login throttling,
  15-minute ES256 access tokens, rotating hashed refresh tokens with reuse detection and
  family revocation, Redis session blocklist for revoked access tokens, TOTP replay rejection,
  WebAuthn single-use challenges / origin / RP ID / sign-count regression checks, 5-minute
  step-up on risky Production deletion.
- **Authorization**: roles on tree nodes, ancestors via recursive CTE, deny-by-default
  middleware, tenant-scoped composite keys, last-owner protection, Auditor read-only with
  audit verification.
- **Gateway**: allowlisted registered upstreams only, path traversal rejection, wrong/missing
  scopes denied, revoked/expired keys denied, client `X-Sentinel-*` stripped, short-lived
  service-audience signed identity, Billing verifies signature/issuer/audience/expiry/`token_use`
  against JWKS (and rejects any extra `X-Sentinel-*` header), atomic Lua rate limiting, every
  blocked request audited.
- **Audit**: transaction-scoped advisory lock, canonical JSON, hash chain, external signed
  checkpoints, verifier restricted to roles with `audit:verify`.
- **Transport/config hygiene**: restrictive security headers, `no-store` on API responses,
  CORS allowlist only (disallowed preflights get 403 and no CORS headers are sent for
  unlisted origins), `x-powered-by` disabled,
  request body limit, Zod validation on all JSON inputs, non-root Docker user, Billing and
  databases not published publicly, no secrets generated/committed by the build.

See [`docs/threat-model.md`](docs/threat-model.md),
[`docs/owasp-api-top10.md`](docs/owasp-api-top10.md),
[`docs/account-recovery.md`](docs/account-recovery.md) and the decision records in
[`docs/adr/`](docs/adr/).

## Known limitations and non-goals

- **Not implemented (optional in the syllabus)**: magic-link email login with Nodemailer,
  self-service password reset, signing-key rotation (key material is a single ES256 key with a
  stable `kid`; rotation would require publishing old + new keys in JWKS while re-signing
  checkpoint anchors or keeping old keys for verification).
- TOTP secrets and passkeys are enrolled through an already-authenticated session; there is no
  admin break-glass HTTP endpoint for account recovery (see the operational recovery plan).
- Access-token revocation uses a Redis blocklist keyed by session; if Redis is flushed, revoked
  sessions can be used again until their access token expires (blocklist is not persisted).
  Refresh tokens and sessions remain revoked in PostgreSQL.
- The audit chain is global and single-writer-locked per transaction; under very high write
  concurrency audit appends serialize on the advisory lock (correctness over throughput).
- Billing is an in-memory demo; charges reset when the Billing process restarts.
- Tests/CI run against real PostgreSQL and Redis; there are no mocks for the database.
- The WebAuthn tests use a small software authenticator to exercise real
  `@simplewebauthn/server` verification; they are not a browser/OS biometric test.

## Project layout

```
src/
  app.ts, server.ts, runtime.ts, config.ts, keys.ts, db.ts, billing-server.ts
  auth/        routes, sessions, tokens, middleware, totp, passkeys
  authz/       permissions, service (recursive CTE + middleware), routes
  apikeys/     service (key generation/hash), routes
  gateway/     gateway proxy, rate-limit Lua
  audit/       chain, checkpoint, verify, routes
  billing/     Billing demo app
  db/migrate.ts, cli/checkpoint.ts, util/*
migrations/    001..006 SQL migrations (purpose comments in each file)
scripts/       verify-token.mjs, demo.mjs
tests/         helpers (context, synthetic WebAuthn) + stage1..stage6 test files
docs/          threat model, ADRs, sequence diagrams, OWASP mapping, recovery & migration plans
.github/workflows/ci.yml
Dockerfile, docker-compose.yml, .env.example, LICENSE
```

## Documentation

- [Threat model](docs/threat-model.md)
- [OWASP API Security Top 10 mapping](docs/owasp-api-top10.md)
- [Sequence diagrams](docs/sequence-diagrams.md)
- [Account recovery plan](docs/account-recovery.md)
- [Audit chain migration plan](docs/audit-chain-migration.md)
- Decision records:
  - [ADR 0001 — TypeScript/ESM stack](docs/adr/0001-typescript-esm-stack.md)
  - [ADR 0002 — ES256 access tokens and JWKS](docs/adr/0002-es256-jwks.md)
  - [ADR 0003 — Refresh rotation, reuse detection and concurrent tabs](docs/adr/0003-refresh-rotation-concurrency.md)
  - [ADR 0004 — Resource-tree RBAC with recursive CTE](docs/adr/0004-rbac-tree-recursive-cte.md)
  - [ADR 0005 — Passkeys, TOTP and step-up](docs/adr/0005-passkeys-totp-stepup.md)
  - [ADR 0006 — API keys, gateway and signed service identity](docs/adr/0006-api-keys-gateway.md)
  - [ADR 0007 — Audit hash chain and external checkpoints](docs/adr/0007-audit-chain-checkpoints.md)

## License

MIT — see [LICENSE](LICENSE).
