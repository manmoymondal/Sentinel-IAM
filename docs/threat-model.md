# Sentinel IAM — Threat Model

Scope: the Sentinel IAM service (auth, sessions, passkeys/TOTP, RBAC, API keys, gateway,
audit chain) and the demo Billing service it fronts. The hosting operating system, container
runtime, database/Redis administration, TLS terminator and client devices are outside the
code's trust boundary but are discussed as assumptions.

## Assets

| Asset | Where it lives | Why it matters |
| --- | --- | --- |
| User passwords | Only Argon2id hashes in `users.password_hash`; plaintext exists transiently in request memory | Credential compromise enables account takeover and password reuse attacks |
| ES256 signing private key | `SIGNING_KEYS_DIR/signing-key.json` (`0600`), generated at startup | Forgery of access tokens, gateway identities and audit checkpoints |
| TOTP encryption key | `TOTP_ENCRYPTION_KEY` env or `SIGNING_KEYS_DIR/totp-encryption.key` | Decrypts TOTP secrets stored in `user_totp` |
| Refresh tokens | HttpOnly cookie (client) + SHA-256 hashes in `refresh_tokens` | Long-lived session hijack if stolen |
| Access tokens | Client memory / Authorization header | 15-minute bearer capability |
| Passkey credentials | Public keys and counters in `webauthn_credentials` | Account authentication factors |
| API keys | Shown once to caller; `api_keys.key_hash` + `key_prefix` in DB | Programmatic access to Billing via the gateway |
| Gateway service registry | `gateway_services` | Controls where the gateway may proxy (SSRF boundary) |
| Signed gateway identity | Short-lived header `X-Sentinel-Identity` | Tells Billing which org/key/scopes the request is for |
| Audit log | `audit_logs` (hash-chained) | Forensics, non-repudiation, compliance evidence |
| Signed checkpoints | `CHECKPOINT_DIR/checkpoint-*.json` (outside PostgreSQL) | Independent tamper-evidence anchor for the audit chain |
| Redis ephemeral state | Challenges, login failure counters, rate-limit windows, session blocklist | Replay prevention and abuse throttling |

## Actors and trust boundaries

- **Anonymous internet caller**: can reach `/health`, `/.well-known/jwks.json`, `/auth/register`,
  `/auth/login`, passkey login options/verify and `/gateway/*` (with an API key).
- **Authenticated user**: has a session and may belong to organizations with scoped roles.
- **Organization Owner / Admin**: manages members, roles, resources, API keys, checkpoints and
  audit verification for their tenant (Owner also has `org:delete`, though no delete route is
  exposed).
- **Developer**: can read/create/update/delete resources and manage API keys only in the
  subtree where a role is assigned (e.g., Staging, not Production).
- **Auditor**: read-only within scope plus `audit:read`/`audit:verify`.
- **Program with API key**: reaches only allowlisted services under `/gateway/:service/*`,
  subject to key validity, scope and rate limit.
- **Billing service**: on a private Docker network; trusts only gateway-signed identities
  verified against IAM's public JWKS (signature, `iss`, `aud`, `exp`, `kid`, `token_use`) and
  rejects any request carrying unexpected `X-Sentinel-*` headers.
- **Insider / compromised database role**: can read/write application tables, including
  `audit_logs`, hashes and public keys, but does **not** have filesystem access to signing keys
  or checkpoint files (assuming deployment separates DB admin from app host; see residual risks).
- **Network attacker**: assumed to be blocked from reading/modifying traffic by TLS in
  production (Compose demo runs plain HTTP on localhost).

## Threats and mitigations

### Credential attacks

| Threat | Mitigation | Evidence/tests |
| --- | --- | --- |
| Password database leak reveals passwords | Argon2id (19 MiB, t=2, p=1) with per-password salt; no plaintext or reversible storage; responses never include `password_hash` | `stage1` register test asserts hash prefix `$argon2id$` |
| Online password guessing / credential stuffing | Per-email Redis failed-attempt counter (Lua INCR+EXPIRE), lockout `429` + `Retry-After`; success clears counter; dummy Argon2 hash for unknown emails reduces enumeration timing | `stage1` limiter test |
| User enumeration via login/register responses | Login always returns generic `invalid_credentials` for unknown user or wrong password; timing closer via dummy hash; register does return `409 email_taken` (accepted trade-off for UX) | `stage1` |
| TOTP code replay or reuse | `user_totp.last_used_step` only advances atomically when `last_used_step < step`; same/earlier step returns `totp_reused`; ±1 step window size limits capture window | `stage4` TOTP reuse test |
| TOTP secret theft from database | Secret stored AES-256-GCM (`v1.<iv>.<tag>.<ct>`) with key kept outside the DB | `stage4` asserts ciphertext does not contain Base32 secret |
| Passkey assertion replay | 300 s single-use Redis challenge deleted with `GETDEL` before verification (even on failed verification); origin, RP ID hash and user-verification flag checked | `stage4` registration/login replay tests |
| Passkey cloning / counter rollback | Stored signature counter must increase whenever stored or presented counter is non-zero; regression → `401 sign_count_regression`, high-severity audit event, credential unchanged | `stage4` sign-count test |
| Wrong-origin phishing ceremony | `expectedOrigin` and `expectedRPID` enforced by `@simplewebauthn/server` | `stage4` wrong-origin registration test |
| Password-only login on TOTP-enabled accounts | Login requires `totpCode` once enabled; missing → `401 totp_required` | `stage4` |

### Session and token attacks

| Threat | Mitigation | Evidence/tests |
| --- | --- | --- |
| Access token forgery / alg confusion | ES256 only (`algorithms:['ES256']`), signature verified with the key whose `kid` matches the configured signing key; alg `none`/HS256 rejected; issuer/audience/exp checked with zero clock tolerance | `stage1` altered, wrong-key and expired token tests; `verify-token.mjs` |
| Refresh token theft via XSS | Refresh token only in `HttpOnly`, `SameSite=Strict`, path `/auth` cookie; JS cannot read it; access token is short-lived and kept out of cookies | `stage2` cookie flags test |
| CSRF on refresh | `SameSite=Strict` cookie plus JSON-only API and strict CORS allowlist; no state-changing GET routes | `stage2`, `app.ts` CORS tests not exhaustive |
| Refresh token theft/replay | Token is 256-bit random, only hash stored; each use atomically marks the old token and issues a child with `parent_id`/`replaced_by_id`; replay outside the concurrency window revokes the **entire family** and blocks the session's access tokens in Redis; high-severity audit alert | `stage2` reuse test |
| Two tabs racing rotates token and one loses | If an already-used token has an active replacement and arrived within `REFRESH_CONCURRENCY_WINDOW_MS` (100 ms default) of the rotation timestamp, return `409 refresh_in_progress` without revoking; the winning tab's cookie keeps the session. Longer-delayed replays revoke the family | `stage2` concurrent test (window 1000 ms) |
| Continued use of access tokens after logout/revocation | Session revoke/logout/reuse writes Redis blocklist key `auth:blocklist:sid:<sid>` checked on every authenticated request (TTL = access token TTL + 60 s) | `stage2` revocation tests |
| Refresh token database theft | Stored hashes only (SHA-256), token value is not logged; DB leak does not yield usable refresh tokens | `stage2` hash test |
| Session fixation | New random session id and refresh token generated at login; no session id accepted from the client | code review |
| Step-up bypass on risky action | `enforceStepUp` compares `auth_time` in the verified token against `now` with 300 s limit; stale login gets `403 step_up_required`; step-up requires password or TOTP (when enabled), updates the session's `auth_time` and issues a new token; old token stays stale | `stage4` old login 403 → reverify → 200 test |
| Token replay from logs | Passwords, access/refresh tokens and API keys are never logged or included in audit metadata; only key prefixes and session/resource ids are recorded | gateway blocked-audit test checks no `sk_` in audit metadata |
| JWT kid / key rotation abuse | Server insists `protectedHeader.kid === configured kid`; JWKS exposes only the public JWK; private key file mode `0600` and git-ignored | `stage1` JWKS assertions |

### Authorization and tenant isolation

| Threat | Mitigation | Evidence/tests |
| --- | --- | --- |
| Horizontal privilege escalation across organizations | Every resource lookup is scoped by `org_id`; recursive role query joins on `(org_id, id)`; composite FKs on resources/members/role_assignments make cross-tenant links fail at DB level | `stage3` cross-org tests + DB FK test |
| Vertical privilege escalation | Static role→permission map; routes declare required permission; deny-by-default middleware returns 403 if resolver is missing/unknown; missing/nonexistent target denied or 404 only where explicitly allowed | `stage3` no-role member tests |
| Developer edits Production | Developer role assigned on Staging node; Production is a sibling subtree, so ancestor query returns no role there. Production deletion additionally requires step-up | `stage3` Staging vs Production, `stage4` step-up test |
| Mutating role assignments as read-only role | Auditor lacks member/role/resource mutation permissions; checkpoint creation requires owner/admin | `stage3` auditor test |
| Last owner removal / orphaned org | Removing a member or revoking a role assignment checks whether it would leave no distinct `owner` on the organization root (`owner` on a subtree does not count) → `409 last_owner`; ownership changes lock the organization row so concurrent revocations cannot race | `stage3` last-owner tests |
| Deleting organization through resource route | Resource delete rejects `type === 'organization'` | code review (`authz/routes.ts`) |
| Unauthorized audit access | Org audit listing requires `audit:read` on root; verify requires `audit:verify`; checkpoints require `audit:checkpoint`; Developers denied even globally | `stage3` auditor/developer tests |

### Gateway, API keys and SSRF

| Threat | Mitigation | Evidence/tests |
| --- | --- | --- |
| API key leakage from DB | Store SHA-256 hash and 6-char prefix only; key displayed once; list endpoint never returns key or hash | `stage5` hashing/list test |
| API key guessing | 240 bits random; lookup by full SHA-256 hash | code review |
| Revoked/expired key use | Gateway checks `revoked_at` and `expires_at` on every request → `401 api_key_revoked` / `api_key_expired`, audit event | `stage5` tests |
| Wrong scope / broken function-level auth | Required scope is `<service>:<read|write>` derived from HTTP method; read-only key cannot POST, write-only cannot GET; insufficient → `403`, audit event | `stage5` scope tests |
| SSRF via arbitrary upstream | Only services in `gateway_services` are reachable; slug pattern restricted; target URL built from registered `base_url` origin + validated path; encoded `.`/`..`/slashes rejected; userinfo in URL rejected; redirects not followed by proxy (plain `http.request`) | `stage5` unknown service and traversal tests |
| Fake `X-Sentinel-*` / spoofed identity or org | Gateway removes all client `X-Sentinel-*`, `X-Forwarded-*`, `Forwarded`, `Authorization`, `X-API-Key`, `Cookie`, hop-by-hop headers before proxying, then adds its own signed `X-Sentinel-Identity`; Billing rejects missing/invalid identity and any additional `X-Sentinel-*` header | `stage5` fake header test and Billing tests |
| Cross-service / cross-audience identity reuse | Identity token has `aud=<service>` and `token_use:"gateway_identity"`, 30 s TTL; Billing verifies `iss`, `aud`, `exp`, `alg`, `kid`, `token_use` via JWKS | `stage5` Billing issuer/audience/expiry/token_use/wrong-key tests |
| Brute force / resource exhaustion through gateway | Atomic Redis sorted-set sliding window per API key with Lua; `429` + `Retry-After`; blocked request audited; upstream connect/response timeout 10 s | `stage5` rate-limit test |
| Forwarded header trust confusion | Gateway does not trust incoming forwarding headers (replaces `x-forwarded-for`/proto with its own view); `TRUST_PROXY` is off by default, enabled only behind a trusted proxy | code review |
| Billing exposed directly to host | Compose puts Billing only on the `internal: true` `billing-internal` network with no published port; only IAM is attached to both that network and the published edge | `docker-compose.yml` |
| Requests smuggling body past auth | Gateway middleware is mounted before `express.json()` and streams the raw body; blocked requests never reach `next()` | `app.ts`, `stage5` POST test |

### Audit log and evidence integrity

| Threat | Mitigation | Evidence/tests |
| --- | --- | --- |
| Row modification | Each row's SHA-256 hash covers seq, org, actor, action, resource, metadata (canonical JSON), IP, UA and ISO timestamp; verifier recomputes and reports `hash_mismatch` | `stage6` changed-row test |
| Row deletion or reordering | `prev_hash` links each row to the previous hash; verifier recomputes sequential linkage → `prev_hash_mismatch`; deleting the checkpoint anchor row → `checkpoint_row_missing` | `stage6` deleted-row and anchor tests |
| Complete chain rewrite by DB attacker | Attacker can recompute all hashes, but the latest checkpoint file is stored outside the DB and signed with the ES256 key; its signed hash will not match the rewritten anchor row → `checkpoint_hash_mismatch` | `stage6` rewritten-chain test |
| Checkpoint file tampering / deletion | Latest checkpoint is verified as a JWS (ES256 + `kid` + payload binding) → `checkpoint_signature_invalid`; missing files → `checkpoint_missing` | `stage6` checkpoint tampering test |
| Concurrent writers fork the chain | Every append and checkpoint takes transaction-scoped `pg_advisory_xact_lock(741852963)` before reading the head/next seq; serializes chain appends across instances; startup backfill takes same lock | code review + `ensureAuditChainReady` test |
| Legacy rows without hashes | Migration adds nullable columns, orders existing rows, and startup backfill hashes them under lock; idempotent; operator creates checkpoint immediately after upgrade | `stage6` legacy row test, migration doc |
| Audit log silently truncated to empty | Genesis checkpoint (`seq 0, hash 000…`) exists from first start; verifying an emptied DB against that checkpoint still validates only if latest checkpoint is genesis. **Residual risk**: an attacker who can delete *all* audit rows *and* delete/replace checkpoint files with an old genesis file can hide later history unless checkpoints are shipped off-host/WORM. Documented in residual risks. | `stage6` missing checkpoint / anchor tests |
| Forged checkpoint signed without private key | Requires ES256 private key; key file `0600`, directory outside DB; key not committed | threat model / config |
| Unauthorized verification/checkpoint calls | `audit:verify` for verify, `audit:checkpoint` for signing; unauthenticated → 401, developers → 403 | `stage3` tests |

### Input validation, misconfiguration and abuse

- All JSON endpoints validate with Zod schemas (email formats, password length 12–128,
  slugs constrained, UUIDs, scope regex, numeric limits, ISO expiry in future). Validation
  failures return `400 validation_error` without echoing secrets.
- Invalid JSON → `400 invalid_json`; bodies over 100 kB → `413 payload_too_large`.
- Security headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin`, restrictive
  `Permissions-Policy`, `Cache-Control: no-store` except JWKS (`public, max-age=300`).
  `x-powered-by` disabled.
- CORS: only origins listed in `CORS_ORIGINS` receive `Access-Control-Allow-*`; preflight from
  any other origin → `403`.
- Errors: unhandled exceptions return generic `500 internal_error`; logs contain only the
  error message, never request bodies or tokens.
- Secrets: `.env*` (except `.env.example`), `data/`, keys, checkpoints, logs are git-ignored;
  signing keys generated at runtime with mode `0600`; Docker runtime runs as unprivileged `node`.
- Passwords in memory are transient; Argon2 hashing is async so it does not block the event loop.

## Residual risks and operational assumptions

1. **Audit checkpoint availability vs. deletion**: checkpoints live on the IAM host filesystem.
   An attacker with root on the host (or the ability to roll back the entire `sentinel-data`
   volume plus the DB) can restore an older consistent checkpoint+DB snapshot ("truncation to
   a past state"). Stronger guarantees require periodically exporting checkpoints to append-only
   / WORM storage or a separate trust domain (e.g., a transparency log). The API and verifier
   only guarantee the latest available checkpoint is valid and anchored.
2. **Checkpoint rollback within available files**: `verifyLatestCheckpoint` checks the
   greatest-numbered file present. Deleting the newest checkpoint files falls back to an older
   valid checkpoint; newer rows are still hash-chain verified but no longer anchored by a fresh
   checkpoint. Operators can compare checkpoint sequence numbers externally.
3. **Signing key compromise**: a stolen ES256 private key allows forging access tokens,
   gateway identities and checkpoints until contained. Rotation is not implemented (optional
   syllabus extra); rotate by replacing key material, invalidating sessions, revoking API keys,
   re-signing a new checkpoint anchor under the new key, and retiring the old key.
4. **TOTP secret key compromise**: AES-GCM key and encrypted secrets should be separated; env
   key takes precedence over generated file. Rotating the key requires re-enrolling TOTP.
5. **Redis loss/flush**: blocklist and challenges are ephemeral. Losing Redis re-enables revoked
   access tokens until their 15-minute expiry (refresh tokens remain revoked in PostgreSQL),
   clears login failure counters and rate-limit windows, and invalidates in-flight passkey
   challenges (safe failure). Redis persistence is disabled in Compose; production should run
   with replication/AOF as appropriate.
6. **Account recovery**: no self-service recovery codes or admin break-glass endpoint exists.
   The operational plan (`docs/account-recovery.md`) relies on multiple passkeys, TOTP plus
   backup, and controlled DB-level intervention with dual control and audit.
7. **Rate limiting scope**: login throttling is per email (an attacker can spread attempts
   across many emails); gateway limiting is per API key; there is no global edge rate limit.
   Deploy behind an edge limiter/WAF for volumetric protection.
8. **In-memory Billing**: charges are not persisted; it is a demo upstream, not a financial
   system of record.
9. **Account enumeration**: `POST /auth/register` returns `409 email_taken`; `POST
   /auth/passkeys/login/options` returns the same response shape for unknown accounts, but a
   known account with registered passkeys receives a populated `allowCredentials` list, so
   that endpoint reveals whether an email has passkeys. Acceptable for this scope (typical of
   username-first WebAuthn flows).
10. **No TLS in Compose**: the one-command stack is HTTP on localhost. Production must terminate
    TLS and set `COOKIE_SECURE=true`, `WEBAUTHN_ORIGIN=https://…`, and `TRUST_PROXY=true` only
    when a trusted proxy overwrites forwarding headers.
11. **Database/Redis compromise**: DB attackers can read emails, metadata, public keys, hashes
    and (encrypted) TOTP secrets, and can deny service; they cannot directly read passwords,
    refresh tokens, API keys, TOTP plaintext (without the key), or the signing private key.
    Audit tampering is detectable up to the checkpoint limitations above.
12. **Container host**: Docker daemon, volume permissions and network policy are trusted.
    Compose publishes Postgres/Redis on `127.0.0.1` for local development; production should
    not publish them.
