# ADR 0006 — API keys, gateway and signed service identity

- **Status**: Accepted
- **Date**: 2026-12-25

## Context

Stage 5 lets programs call registered internal services (demo: Billing) through IAM's gateway.
Requirements: keys shown once with only hash + first six random characters stored; scopes and
expiry; revoke; proxy `/gateway/*` only to registered services; verify key and scopes; atomic
sliding-window rate limit; strip client `X-Sentinel-*` headers and add a short-lived signed
identity; Billing verifies signature, issuer, audience and expiry; record blocked requests.
Billing must run on a private Docker network (no public port).

## Decision

### API keys

- Key format: `sk_` + 40 base64url characters derived from 30 random bytes (240 bits).
  Generated in `src/apikeys/service.js`. The first 6 random characters after `sk_` are stored
  as `key_prefix` for display; the full key is hashed with SHA-256 hex and stored as
  `key_hash` (unique). The plaintext key is returned only in the `201` create response and is
  never stored, logged or included in audit metadata.
- `api_keys` belongs to an organization and optionally to a specific resource (composite FK
  `(org_id, resource_id) → resources(org_id, id) ON DELETE SET NULL (resource_id)`), carries
  `scopes TEXT[]`, `expires_at`, `revoked_at`, `last_used_at`, and `created_by`.
- Scopes look like `service:read` / `service:write` (regex `^[a-z][a-z0-9-]{0,31}:(read|write)$`);
  duplicates are collapsed; `expiresAt` must parse and be in the future. Creation requires
  `apikey:create` on the org root (or on the `resourceId` in the body, which must belong to
  the org). Listing requires `apikey:read` on root. Revocation requires `apikey:revoke` on
  the key's resource (or root) and sets `revoked_at = COALESCE(revoked_at, now())`. Creation
  and revocation are audited (`apikey.created`, `apikey.revoked`) with prefix/name/scopes only.

### Gateway

- `/gateway/:service/*` is mounted **before** `express.json()` and streams the raw request body
  to the upstream, so there is no body re-serialization and blocked requests never fall
  through to normal JSON handling. The `gateway_services` table is the allowlist; the app seeds
  a `billing` row from `BILLING_SERVICE_URL` on each start (upsert on slug). Unknown slugs →
  `404 service_not_found`.
- Key extraction accepts `Authorization: Bearer sk_…` or `X-API-Key: sk_…`. Lookup is by
  SHA-256 hash. Order of checks: path validity → key present → key known → not revoked → not
  expired → service registered → required scope (`<service>:read` for GET/HEAD, `:write`
  otherwise) → upstream URL validity → rate limit → sign identity → proxy.
- **Path safety / SSRF containment**: service slug is `[A-Za-z0-9-]{1,64}`; target path is
  split into segments and rejected (`400 invalid_path`) if any percent-decoded segment is
  `.`, `..`, contains `/` or `\`, or fails decoding. The target URL is built from the
  registered service's `base_url` (http/https only; userinfo rejected) and the final URL is
  required to keep the same origin. No redirects are followed. Request headers that could
  spoof identity or routing (`x-sentinel-*`, `x-forwarded-*`, `forwarded`, `authorization`,
  `x-api-key`, `cookie`, `host`, hop-by-hop headers) are stripped; `Host` is set from the
  target, `X-Sentinel-Identity` is added, and `X-Forwarded-For`/`X-Forwarded-Proto` are set
  from the gateway's own view. Upstream requests time out after 10 s; connection/proxy errors
  → `502 bad_gateway`.
- **Rate limit**: Redis sorted set per API key (`gateway:rate:<keyId>`) with an atomic Lua
  script: `ZREMRANGEBYSCORE` outside the window, `ZCARD`, if below the limit `ZADD` a unique
  member with score `now` and `PEXPIRE`, return allowed/count/retry delay. Rejected requests get
  `429 rate_limited` with `Retry-After`. Limit/window come from `GATEWAY_RATE_LIMIT_MAX`
  (60) and `GATEWAY_RATE_LIMIT_WINDOW_MS` (60000). The limit is per API key, not per org/IP.
- **Signed identity**: after all checks, the gateway signs a short-lived (default 30 s) ES256
  JWT with the same key as access tokens and `kid`: header `alg: ES256`, `kid`; claims
  `iss: sentinel-iam`, `aud: <service slug>`, `sub: <api key id>`, `jti`, `iat`, `exp`,
  `token_use: "gateway_identity"`, `org_id`, `key_id`, `key_prefix`, `resource_id`, `scopes`.
  It is sent as `X-Sentinel-Identity`; API key material and cookies never reach the upstream.
- **Blocked requests**: every denial writes `gateway.request_blocked` through the normal audit
  chain inside `sendBlocked()` with reason (`missing_api_key`, `invalid_api_key`,
  `api_key_revoked`, `api_key_expired`, `service_not_found`, `insufficient_scope`,
  `invalid_path`, `rate_limited`, `invalid_service_url`, `upstream_error`), method, truncated
  path, `keyPrefix` and org when known — never raw key/hash. Audit write failure is logged but
  cannot turn a denial into an allow.
- **Billing** (`src/billing/app.js`, `src/billing-server.js`) listens on `BILLING_PORT` (4001)
  behind a private network. It fetches IAM's public JWKS (`JWKS_URL`) via `createRemoteJWKSet`
  and verifies `X-Sentinel-Identity` with `algorithms: ['ES256']`, `issuer`, `audience:
  "billing"`, expiry tolerance 0, required `kid`, `token_use`, claim shapes, and rejects any
  request carrying additional `X-Sentinel-*` headers (`400 unexpected_sentinel_headers`).
  `GET /charges` returns only charges for the identity's org plus the identity summary;
  `POST /charges` additionally requires `billing:write` in the signed scopes and validates
  `amount`/`currency`/`description`. Charges are in-memory demo data. Compose attaches Billing
  only to the `internal: true` `billing-internal` network (no published ports); IAM is
  dual-homed to reach it.

## Consequences

- Positive: scalable stateless upstream verification via JWKS; clear per-key scoping and
  revocation; strong SSRF boundary; client-supplied identity headers cannot influence
  Billing; rate limiting is race-free; blocked requests leave an audit trail; Billing is not
  reachable from the host network.
- Negative: `last_used_at` is updated on every allowed request (a write per request; could be
  sampled later). Rate limit is per key only, so an attacker with many keys or an org with
  many keys is not globally limited (edge limiter recommended). In-memory Billing loses charges
  on restart. `gateway_services` has no admin API; changes are deployment/config-driven.
  Short-lived identity means Billing must have reasonably accurate clock and may need to cache
  JWKS (handled by `createRemoteJWKSet`).
- Alternatives considered: forwarding the API key to Billing (rejected — expands secret blast
  radius, Billing would need DB access); mTLS between gateway and Billing (stronger service
  auth but heavier certificate management; not required by the syllabus); network-only trust
  (rejected — any container on the private network could spoof headers); fixed-window rate
  limit `INCR` (rejected — boundary bursts; sorted-set sliding window chosen).

## References

`migrations/005_api_keys_gateway.sql`, `src/apikeys/service.js`, `src/apikeys/routes.js`,
`src/gateway/gateway.js`, `src/gateway/rate-limit.js`, `src/auth/tokens.js`,
`src/billing/app.js`, `src/billing-server.js`, `docker-compose.yml`, `tests/stage5-gateway.test.js`.
