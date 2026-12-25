# ADR 0005 — Passkeys, TOTP and fresh step-up

- **Status**: Accepted
- **Date**: 2026-12-25

## Context

Stage 4 adds phishing-resistant passkeys (WebAuthn), time-based one-time codes (TOTP,
RFC 6238), authentication method references (`amr`) and `auth_time` in access tokens, and a
re-verification window for risky operations (`requireStepUp()`, 5 minutes). The protected
example action is deleting a Production project. Replay of challenges and TOTP codes must be
prevented; sign-count regressions must be rejected; TOTP secrets must not sit in plaintext.

## Decision

### Passkeys / WebAuthn

- Registration and login use `@simplewebauthn/server` v14 with `rpID`, `rpName` and `origin`
  from configuration (`WEBAUTHN_RP_ID`, `WEBAUTHN_RP_NAME`, `WEBAUTHN_ORIGIN`). Attestation
  type is `none`; user verification is required at verification time (`requireUserVerification:
  true`).
- **Challenges** are stored in Redis with a 300 s TTL: `webauthn:reg:<userId>:<challenge>` for
  registration (bound to the authenticated user) and `webauthn:login:<challenge>` with JSON
  `{userId}` for login. Verification consumes the challenge with `GETDEL` **before** doing
  cryptographic verification, so every challenge is single-use even when verification fails
  or is replayed.
- Registration (`POST /auth/passkeys/register/options` then `/verify`) requires an
  authenticated session, verifies origin/rpID/UV, stores the credential's COSE public key
  bytes (`public_key BYTEA`), base64url `credential_id` (unique), `counter`, `transports`,
  `name`, device type and backup state, then audits `auth.passkey_registered`.
- Login options (`POST /auth/passkeys/login/options`) takes an email and returns standard
  options; `allowCredentials` lists the account's credentials when known. For unknown emails the
  response shape is the same with an empty credential list (no obvious account enumeration),
  and the stored challenge has `userId: null` so verification fails closed. Login verification
  (`POST /auth/passkeys/login/verify`) enforces that the email matches the userId bound to the
  challenge. On success it issues a session with `amr: ["passkey"]`, an `auth_time` of now, a
  refresh cookie and an access token, and audits `auth.login` with `method: "passkey"`.
- **Sign-count regression**: `@simplewebauthn/server` rejects a presented counter that is not
  greater than the stored counter when either is non-zero. We map that failure (and our own
  explicit `(stored > 0 || new > 0) && new <= stored` check) to `401 sign_count_regression`
  instead of a generic credential failure, leave the credential unchanged, and append a
  high-severity audit entry `auth.passkey_sign_count_rejected` with the credential id. A
  counter of zero (some authenticators do not implement counters) is accepted while stored
  is zero.
- The credential row is locked `FOR UPDATE` during login verification so concurrent assertions
  cannot both pass the counter check.

### TOTP

- Secrets are 20 random bytes, base32-encoded for the `otpauth://` URL and encrypted at rest
  with AES-256-GCM using a 32-byte key (`TOTP_ENCRYPTION_KEY` env, or generated at
  `SIGNING_KEYS_DIR/totp-encryption.key` mode `0600`). Stored format is
  `v1.<iv>.<tag>.<ciphertext>` (base64url). Setup only creates/overwrites an **unconfirmed**
  secret; enabling requires a valid code and marks the record enabled.
- Codes follow RFC 6238: HMAC-SHA1, 6 digits, 30-second period, ±1 step acceptance window,
  compared with `timingSafeEqual`. Replay prevention is the `user_totp.last_used_step` column:
  verification runs an atomic
  `UPDATE ... SET last_used_step = $step WHERE ... AND (last_used_step IS NULL OR last_used_step < $step)`;
  a matching code whose step is not greater than the last accepted step yields `totp_reused`
  (login `401 totp_reused`, other flows `400 totp_reused`). The code is verified before the
  conditional update, so a wrong code cannot advance the step.
- Once TOTP is enabled, password login requires `totpCode`; otherwise `401 totp_required`.
  Successful TOTP logins carry `amr: ["pwd", "otp"]`. TOTP failures count toward the same
  per-email login limiter. Setup, enable and disable are audited (`auth.totp_setup`,
  `auth.totp_enabled`, `auth.totp_disabled`); the secret is never audited or logged.

### `amr`, `auth_time` and step-up

- Every session records `auth_time` (when the user last proved a factor) and `amr` (array of
  method references). Access tokens embed both. `auth_time` is epoch seconds.
- `requireStepUp()` / `enforceStepUp()` check `now - auth_time <= STEP_UP_MAX_AGE_SEC` (default
  300 s). Stale tokens get `403 step_up_required` with `max_age_seconds: 300`.
- `POST /auth/step-up` verifies a factor against the current session: TOTP code if TOTP is
  enabled, otherwise password. On success it updates the session's `auth_time` to now and
  merges the verified method into `amr` (sorted/deduplicated), audits `auth.step_up`, and
  returns a fresh access token. The old access token keeps its old `auth_time` and remains
  stale, so a second step-up-required action with the old token still fails. Failed step-up
  attempts share a per-user Redis limiter (`auth:stepup:fail:<userId>`).
- `DELETE /resources/:resourceId` performs the normal `resource:delete` permission check; if
  the target resource has `is_production = true` (Production environment or a project under
  it), it additionally requires fresh step-up. Deletion is audited as
  `resource.deleted_production` (versus `resource.deleted`).
- Passkey sessions have `amr: ["passkey"]` and a fresh `auth_time` at login, so a passkey login
  satisfies step-up. Step-up for a TOTP-enabled account requires a fresh unused TOTP code.

## Consequences

- Positive: phishing-resistant option, no plaintext TOTP secret in DB, replay-safe challenges
  and codes, explicit distinct sign-count regression signal/audit, simple and testable step-up
  semantics tied to signed `auth_time`, and no server-side step-up session state beyond
  updating the session row.
- Negative: TOTP ±1 window means a code remains valid for up to ~90 seconds but never twice;
  clients must request a fresh code for step-up immediately after a TOTP login if the same
  time step would otherwise be reused (tests use `step + 1`). A TOTP user who loses their
  authenticator cannot step up or disable TOTP without the operational recovery procedure
  (see `docs/account-recovery.md`). There is no API to rename or delete a passkey yet.
- Alternatives considered: storing TOTP secrets plaintext (rejected); time-window-only TOTP
  replay prevention (rejected — same code could be reused within its window); separate
  step-up tokens with server-side TTL (redundant once `auth_time` is signed and session-bound);
  stateless WebAuthn challenges (rejected — Redis single-use `GETDEL` is straightforward).

## References

`src/auth/passkeys.ts`, `src/auth/totp.ts`, `src/auth/middleware.ts`, `src/auth/tokens.ts`,
`src/auth/routes.ts`, `src/authz/routes.ts`, `migrations/004_passkeys_totp.sql`,
`tests/stage4-stepup-passkeys.test.ts`, `tests/helpers/webauthn.ts`.
