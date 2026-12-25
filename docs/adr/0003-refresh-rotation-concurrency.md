# ADR 0003 — Refresh token rotation, reuse detection and concurrent tabs

- **Status**: Accepted
- **Date**: 2026-12-25

## Context

Access tokens are short-lived (15 minutes) and stateless. Users need longer-lived sessions
without storing reusable bearer secrets in JavaScript-readable storage. Stage 2 requires
rotating refresh tokens, revoking a token *family* on reuse, handling two tabs refreshing at
the same time, and listing/revoking sessions. The classic rotation trade-off is: strict
single-use rotation plus "any reused token revokes the family" will log out a legitimate user
whose two tabs both POST `/auth/refresh` with the same cookie within milliseconds.

## Decision

- **Opaque random refresh tokens** (32 random bytes, base64url) are sent in an HttpOnly,
  `SameSite=Strict`, path-scoped (`/auth`) cookie, `Secure` when `COOKIE_SECURE=true`. Only
  SHA-256 hashes are stored in `refresh_tokens.token_hash`.
- Each login creates a `sessions` row (absolute expiry `REFRESH_TOKEN_TTL_SEC`, default 30 days)
  and one root refresh token. Rotation runs in one transaction:
  `SELECT ... FOR UPDATE` the presented token and its session, reject revoked/expired/inactive
  rows, insert a child token with `parent_id`, update the old row's `used_at` and
  `replaced_by_id`, update `sessions.last_used_at`, and append an `auth.refresh` audit entry in
  the same transaction. The cookie path `/auth` means refresh/logout only; other API calls use
  the Authorization header, reducing CSRF surface.
- **Reuse detection**: if a presented token has `used_at IS NOT NULL`, it is a replay unless it
  is a harmless concurrent race (below). On genuine reuse the service marks the session
  revoked (`revoked_reason = 'refresh_token_reuse'`), revokes every refresh token in the
  session, writes a high-severity `auth.refresh_reuse_detected` audit entry (session id,
  replayed token id, IP/UA), clears the cookie, returns `401 refresh_token_reuse`, and
  blocklists the session id in Redis so already-issued access tokens stop working before their
  15-minute expiry.
- **Concurrent tabs**: the refresh handler captures `arrivedAt = new Date()` at request start.
  When a used token is replayed and its replacement token is still active (unused, unrevoked,
  unexpired), and `arrivedAt <= used_at + REFRESH_CONCURRENCY_WINDOW_MS` (default **100 ms**),
  the request is treated as the losing tab of a race: return `409 refresh_in_progress`
  (no revocation, no cookie change). The winning tab's new cookie keeps the session alive.
  Anything outside that window, or a replay when the replacement has already been used/revoked
  (e.g., replaying `R1` after `R1 → R2 → R3`), revokes the family.
- `GET /auth/sessions` lists the caller's sessions; `DELETE /auth/sessions/:sessionId` and
  `POST /auth/logout` revoke the session and tokens and blocklist the session id. A user can
  only revoke their own sessions (attempts on another user's session roll back and return 404).
- Redis login failure limiting is separate (`auth:login:fail:<email>`, Lua INCR + EXPIRE):
  `LOGIN_MAX_FAILURES` (default 5) within `LOGIN_FAILURE_WINDOW_SEC` (default 900 s) returns
  `429 too_many_attempts` with `Retry-After`; a successful login clears the key. Step-up
  failures use `auth:stepup:fail:<userId>`.

## Consequences

- Positive: stolen refresh tokens are single-use; reuse is detected and terminates the family;
  normal two-tab races no longer cause surprise logouts; hashes only in DB; blocklist closes
  the access-token revocation gap.
- Negative/trade-offs:
  - The 100 ms window is a judgement call. A wider window tolerates slower clients/network but
    lets a thief replay within the window without triggering revocation (they only receive a
    409, not a new token). 100 ms covers typical same-client races; tests use 1000 ms only to
    make the race deterministic.
  - An attacker who steals a token and uses it *before* the legitimate client causes the
    legitimate client's next refresh to look like reuse and revoke the session (fail secure;
    the user must log in again).
  - Sessions have an absolute 30-day lifetime; rotation does not extend `sessions.expires_at`
    (a stolen session cannot be extended indefinitely without re-login).
  - Redis blocklist is ephemeral: if Redis is flushed, revoked access tokens work until their
    short expiry; refresh tokens remain revoked in PostgreSQL.
  - Every authenticated request checks Redis; if Redis is unavailable, requests fail closed.

## Alternatives considered

- **Reuse interval / grace period returning the same replacement token**: would require
  storing/returning the replacement's plaintext, which we deliberately do not retain.
- **No concurrency window (always revoke)**: simplest and strongest, but breaks normal
  multi-tab use; rejected for usability.
- **Token bound to a single tab / per-tab refresh cookies**: avoids races but changes client
  architecture and cookie handling; out of scope.
- **JWT refresh tokens**: harder to revoke and rotate atomically; opaque DB-backed tokens give
  immediate server-side control.

## References

`src/auth/sessions.js`, `src/auth/routes.js`, `migrations/002_sessions_refresh_audit.sql`,
`src/auth/middleware.js`, `tests/stage2-sessions.test.js`.
