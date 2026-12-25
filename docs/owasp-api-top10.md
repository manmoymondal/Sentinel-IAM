# OWASP API Security Top 10 (2023) — Mapping

This document maps each OWASP API Security Top 10 (2023) risk to the Sentinel IAM controls
and the tests that exercise them. It is reviewed at every stage of the build.

| Risk | How Sentinel IAM addresses it | Tests / evidence |
| --- | --- | --- |
| **API1: Broken Object Level Authorization (BOLA)** | Resource access resolves the target resource, loads its `org_id`, and checks the caller's roles via `WITH RECURSIVE` over that resource's ancestor path **within that org**. Composite FKs `(org_id, id)` prevent cross-tenant parent/member/role links. Session revoke verifies session ownership (foreign session → 404 and transaction rollback). API key revoke checks permission on the key's resource. | `stage3`: developer can edit Staging project, cannot edit Production; owner of org A gets 403 on org B resource/org/env; DB composite FK rejection; `stage2`: another user cannot revoke a foreign session. |
| **API2: Broken Authentication** | Argon2id password hashing with per-password salt; dummy hash for unknown emails; Redis failed-login limit with `Retry-After`; 15-minute ES256 access tokens with `iss`/`aud`/`exp` and mandatory `kid`; rotating hashed refresh tokens with reuse detection and family revocation; Redis blocklist for revoked sessions; TOTP with encrypted secret + step monotonicity; WebAuthn origin/RP/user-verification checks, single-use challenges and sign-count regression detection; 5-minute `auth_time` step-up for risky actions. | `stage1`: Argon2id prefix, expired/altered/wrong-key token rejection, login throttle; `stage2`: hash-only refresh storage, reuse revokes family, concurrent tabs, logout/revoke blocklist; `stage4`: TOTP reuse rejected, passkey replay/origin/counter tests, step-up 403→200. |
| **API3: Broken Object Property Level Authorization** | API key responses never include `key` after creation nor `key_hash`; user responses omit `password_hash`; organization/role/member responses expose only needed properties; audit metadata is explicit and excludes raw keys/tokens/passwords; gateway logs only `key_prefix`. | `stage1`: register response has no hash; `stage5`: API key list contains neither key nor hash; blocked-request audit metadata contains no `sk_`. |
| **API4: Unrestricted Resource Consumption** | JSON body limit 100 kB (`413 payload_too_large`); Zod bounds on all string/array/number inputs; audit list limit capped at 500; login failure window; gateway per-key sliding-window rate limit implemented atomically in Redis Lua (no read-modify-write race); Billing has 32 kB body limit; upstream proxy timeout 10 s; Argon2 memory capped at 19 MiB. | `stage1` validation tests; `stage5` rate-limit test (N allowed, next 429 with `Retry-After`, independent windows per key); `stage5` unknown/expired keys. |
| **API5: Broken Function Level Authorization** | Deny-by-default permission middleware on every org/resource route; explicit permission per route (e.g., `audit:checkpoint` only owner/admin; `audit:read`/`verify` exclude developer); Auditor read-only; org deletion unavailable through resource route; role changes audited; global audit verify requires an `audit:verify` role and is denied to developers; checkpoint requires `audit:checkpoint`. | `stage3`: no-role member denied all mutations; auditor can read/verify but cannot patch/checkpoint; developer denied org audit logs and verify (org-scoped and global); unauthenticated verify → 401. |
| **API6: Unrestricted Access to Sensitive Business Flows** | Deleting Production environments/projects requires a fresh step-up (`auth_time` within 300 s); deletion is audited as `resource.deleted_production`; production flag inherits from environment to projects; API key issuance/revocation audited (without key material); gateway access requires scoped keys and is rate limited; login throttling slows credential stuffing. | `stage4`: stale login gets 403 on Production project delete, succeeds after password reverify; Staging edit allowed with stale login; `stage5`: scope separation read vs write. |
| **API7: Server Side Request Forgery (SSRF)** | Gateway proxies only to `gateway_services` rows (seeded `billing`; runtime upsert from `BILLING_SERVICE_URL`), never to user-supplied URLs. Service slug is regex-constrained; path is built from registered `base_url` origin; paths with encoded `.`/`..`/slashes or malformed encoding are rejected (`400 invalid_path`); URL userinfo/other protocols rejected; no redirect following; only GET/POST/etc. streamed to that upstream. Billing has no outbound calls except fetching IAM's JWKS from configured `JWKS_URL`. | `stage5`: unknown service → 404 `service_not_found`; traversal path → 400 `invalid_path`; blocked requests audited. Code review `src/gateway/gateway.ts`. |
| **API8: Security Misconfiguration** | Security headers on all responses (`nosniff`, `DENY`, `no-referrer`, CORP, Permissions-Policy); `Cache-Control: no-store` except JWKS; `x-powered-by` off; CORS allowlist (`CORS_ORIGINS`) with disallowed preflight → 403 and no ACAO for unlisted origins; `.env*`/keys/checkpoints/git-ignored; runtime secret files `0600`; non-root `node` Docker user; Billing only on an `internal: true` network with no published ports; Postgres/Redis published only on loopback for dev; generic 500 errors without stack traces; `TRUST_PROXY` opt-in. | `stage1` health/JWKS; `stage5` fake-header and blocked audit tests; `docker-compose.yml`, `Dockerfile`; `npm run typecheck` in CI. |
| **API9: Improper Inventory Management** | Versioned SQL migrations tracked in `schema_migrations`; single explicit Express app assembly; `/health` reports dependency status; `/` exposes only service metadata; JWKS is the only public key surface; API keys carry scopes and optional expiry and are listed/revoked per org; audit checkpoints are named by sequence. Docs list all endpoints, environment variables and limitations. | `migrations/001`–`006`; `stage1` health; `stage5` expiry/revocation tests; README API reference. |
| **API10: Unsafe Consumption of APIs** | Billing treats upstream requests as untrusted: requires `X-Sentinel-Identity`, verifies JWS signature + `kid` via JWKS, `iss`, `aud`, `exp`, `alg: ES256`, `token_use`, claim shapes, and rejects any extra `X-Sentinel-*` headers injected by clients. Gateway strips client `Authorization`, `X-API-Key`, `Cookie`, `X-Sentinel-*`, `X-Forwarded-*`, `Forwarded`, hop-by-hop headers and sets a fresh identity. Gateway never forwards cookies or API keys upstream. | `stage5`: Billing accepts only valid identity; rejects missing, malformed, wrong issuer/audience/expiry/token_use, wrong key signature, and extra sentinel headers; gateway fake-header tests. |

## Per-stage abuse tests

Every stage has attack-oriented tests alongside happy paths:

- **Stage 1**: malformed email / short password; duplicate email case-insensitive; password hash
  never returned; altered signature, wrong signing key, expired token; login lockout.
- **Stage 2**: refresh cookie flags; DB stores only hash; concurrent refresh (409, family stays
  alive); stale token replay revokes family and blocks access token; foreign session revoke → 404
  and rollback; expired refresh rejected.
- **Stage 3**: member with no role denied everywhere; developer blocked on Production and on
  other orgs; roles cannot be assigned cross-tenant (app + FK); removing the last root owner
  or revoking its owner role returns `409 last_owner` (subtree owners do not count);
  auditor cannot mutate; developer cannot read/verify audit logs.
- **Stage 4**: TOTP required after enable; reused TOTP rejected; wrong step-up password;
  old token still denied after another token steps up; passkey registration/login challenge
  replay rejected; wrong origin rejected; sign-count regression rejected and audited.
- **Stage 5**: fake `X-Sentinel-*` headers alone rejected; forged identity stripped/replaced;
  wrong scope read/write; revoked/expired/bogus keys; unknown service; path traversal; rate
  limit; blocked requests audited; Billing verifies every identity claim.
- **Stage 6**: changed row; deleted row; deleted checkpoint anchor; fully rewritten chain;
  tampered checkpoint payload/signature; missing checkpoints; legacy row backfill.

## Residual gaps

See `docs/threat-model.md` for residual risks: no global edge rate limiting (login limiter is per
email, gateway limiter per key), no signing key rotation, no self-service account recovery,
audit checkpoint rollback if both DB and checkpoint volume are rolled back together, and HTTP
demo defaults in Compose (must be TLS in production).
