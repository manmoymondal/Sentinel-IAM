# Account Recovery Plan

This document describes how a Sentinel IAM account is recovered when a passkey (or TOTP
authenticator) is lost, and the operational controls around the parts that intentionally have
no self-service API. It is a runbook and design plan, not an automatic backdoor.

## Principles

1. **No silent bypass.** There is no "recovery login" endpoint, no security questions, no
   magic link that skips a factor, and no API for an administrator to disable another user's
   second factor. Any recovery that requires operator access is a break-glass procedure with
   identity proof, dual control and an audit trail.
2. **Passwords remain a baseline factor.** Every account is created with a password
   (Argon2id). A lost passkey alone never locks a user out as long as they know their password
   and, if TOTP is enabled, still have their TOTP code.
3. **Users should enroll redundancy before losing a factor.** Passkey registration can be
   repeated while logged in to enroll a second device (e.g., phone + laptop); TOTP should be
   stored in an authenticator that supports backup/export or a hardware key.
4. **Least privilege for operators.** Application/DBA access is required only for the TOTP
   break-glass path, and every use is logged in the operations incident system and reviewed.

## What is implemented today

| Capability | Status |
| --- | --- |
| Login with password (+ TOTP when enabled) | Yes (`POST /auth/login`) |
| Login with a passkey (single-factor passkey login) | Yes (`POST /auth/passkeys/login/options` + `/verify`) |
| Register an additional passkey while logged in | Yes — repeat `POST /auth/passkeys/register/options` + `/verify` |
| List or delete a passkey via API | No (DB operation, see below) |
| Disable TOTP with a fresh code | Yes (`POST /auth/totp/disable`) |
| Break-glass disable TOTP via API | No — offline DB runbook below |
| Self-service password reset / magic link / recovery codes | Not implemented (optional syllabus extras) |
| Admin session revocation for another user via API | No — user can revoke own sessions; break-glass below |

## Scenario matrix

| Lost factor | Can user self-recover? | Procedure |
| --- | --- | --- |
| Passkey only (password known, TOTP not enabled) | Yes | Log in with password; enroll replacement passkey; request removal of lost passkey (operator DB cleanup) |
| Passkey only (password known, TOTP enabled and available) | Yes | Log in with password + TOTP code; enroll replacement passkey; request removal of lost passkey |
| Passkey only (password known, TOTP enabled, TOTP also lost) | No | TOTP break-glass (below); then enroll new passkey and TOTP |
| Passkey lost, password forgotten, TOTP available | Partially | TOTP alone cannot log in (no TOTP-only login route); break-glass path needed for password reset too (not automated) |
| TOTP device lost (password + passkey available) | No, not fully | Passkey login works, but `POST /auth/totp/disable` requires a TOTP code; TOTP break-glass required to remove the TOTP row |
| Both passkey and TOTP lost (password known) | No | TOTP break-glass; re-enroll TOTP and passkeys |
| All factors lost | No | Identity-proof + break-glass + password reset procedure under dual control |

Note: passkey login creates a session with `amr: ["passkey"]` and does not ask for TOTP even
when TOTP is enabled; TOTP is an additional factor for password login and step-up, not a
blanket second factor for passkey login. If policy requires a second factor for passkey logins
(e.g., high-value organizations), that would be a future product decision (e.g., require TOTP
or a second passkey in `POST /auth/step-up` before issuing a session).

## Runbook A — lost passkey (password still known)

1. User logs in at `POST /auth/login` with email + password and, if TOTP is enabled, a fresh
   TOTP code. (If the user is still logged in on another device they can use that session.)
2. With the resulting access token, user enrolls a replacement passkey:
   - `POST /auth/passkeys/register/options` (`Authorization: Bearer …`)
   - complete browser/device WebAuthn ceremony
   - `POST /auth/passkeys/register/verify` with the credential and a name such as
     "Replacement YubiKey".
3. The lost passkey should be removed so that whoever finds it cannot use it. Until a
   passkey-management API exists, an operator performs the removal after verifying the request
   through the support identity-check process (ticket, video call or manager confirmation):
   ```sql
   -- Confirm the user and credential with the user present (last 4 chars / name / created_at)
   SELECT id, credential_id, name, created_at, last_used_at
   FROM webauthn_credentials WHERE user_id = '<user-uuid>';

   DELETE FROM webauthn_credentials
   WHERE user_id = '<user-uuid>' AND credential_id = '<credential-id>';
   ```
   Run this in a transaction; record the ticket id, operator names and credential id in the
   incident record. The audit chain is unaffected (it records auth events, not credential
   table rows); if the user logged in during recovery, `auth.login` and
   `auth.passkey_registered` entries are already in the audit log.
4. Optional hardening: if the user suspects the lost device is compromised, have them revoke
   all other sessions via `GET /auth/sessions` + `DELETE /auth/sessions/:id` from the new
   session. Revoked sessions are blocklisted immediately.
5. Create a fresh checkpoint (`POST /audit-logs/checkpoint` as owner/admin or
   `npm run audit:checkpoint` locally; in the Docker runtime image use
   `docker compose exec iam npm run audit:checkpoint:prod`) and confirm `GET /audit-logs/verify`
   returns `ok: true`.

## Runbook B — lost TOTP device (TOTP break-glass)

This is the only routine recovery that needs operator database access, because a TOTP-enabled
account cannot complete password login or step-up without a code and there is intentionally no
API to remove another user's TOTP.

**Controls**

- Two-person rule: the request must be approved by the organization Owner/Admin (or support
  lead) and executed by a platform operator/DBA; neither acts alone.
- Identity verification: video call with photo ID or equivalent, plus confirmation through
  the organization's registered contact. Record ticket id, timestamps, verifier names and
  account email.
- Least privilege: the DBA uses a break-glass account, not day-to-day credentials.
- Maintenance window: announce and monitor; execute only while the user is present.
- Record: incident ticket (outside the database) plus a post-recovery audit checkpoint.

**Procedure**

1. Verify identity and approval as above. Locate the user and confirm TOTP is enabled:
   ```sql
   SELECT u.id, u.email, t.enabled, t.enabled_at, t.last_used_step
   FROM users u LEFT JOIN user_totp t ON t.user_id = u.id
   WHERE lower(u.email) = lower('<email>');
   ```
2. In a transaction, remove the TOTP enrollment and revoke existing sessions/tokens so the
   recovery starts cleanly:
   ```sql
   BEGIN;
   SELECT id FROM users WHERE lower(email) = lower('<email>') FOR UPDATE;

   DELETE FROM user_totp WHERE user_id = '<user-uuid>';
   UPDATE refresh_tokens
     SET revoked_at = COALESCE(revoked_at, now())
   WHERE session_id IN (
     SELECT id FROM sessions WHERE user_id = '<user-uuid>' AND revoked_at IS NULL
   );
   UPDATE sessions
     SET revoked_at = COALESCE(revoked_at, now()),
         revoked_reason = COALESCE(revoked_reason, 'recovery')
   WHERE user_id = '<user-uuid>' AND revoked_at IS NULL;
   COMMIT;
   ```
3. Immediately blocklist the just-revoked sessions' access tokens in Redis so they cannot be
   used for the remaining access-token lifetime (until expiry, at most 15 minutes by default):
   ```bash
   # Use the same REDIS_URL as the service. Capture session ids BEFORE the UPDATE above if needed.
   redis-cli -u "$REDIS_URL" SET "auth:blocklist:sid:<session-uuid>" 1 EX 960
   ```
   (The application's blocklist TTL is `ACCESS_TOKEN_TTL_SEC + 60`; 960 s matches the default.)
   There may be several active session ids; set one key per id.
4. User logs in with `POST /auth/login` using email + password (no TOTP required now).
5. User immediately re-enrolls TOTP: `POST /auth/totp/setup` → scan `otpauthUrl` → confirm
   with `POST /auth/totp/enable` using a current code. Store the secret in a backup-capable
   authenticator. If the user has not yet enrolled a passkey, enroll one or two now.
6. Have the user revoke any remaining old sessions (`GET /auth/sessions`,
   `DELETE /auth/sessions/:id`).
7. Owner/Admin creates a checkpoint and verifies the chain (`GET /audit-logs/verify`).
8. Close the incident: attach evidence of identity verification and approval, confirm the
   user's new factors work, and review why the TOTP device was lost.

**What is not logged automatically:** direct SQL runbook steps do not write `audit_logs`
(the application was not involved). The incident ticket is the system of record for the
break-glass action. If manual changes must be reflected in the audit chain, a future admin
tool should append an event through the normal `appendAudit` path with the incident ticket id
in metadata; do not hand-insert audit rows.

## Runbook C — lost passkey and forgotten password

- If TOTP is lost too, follow Runbook B first.
- Password reset is not implemented (optional extra). Under break-glass, after identity
  verification and approval, a DBA could replace `users.password_hash` with an Argon2id hash
  generated with the same parameters (`memoryCost=19456, timeCost=2, parallelism=1`,
  Argon2id) for a temporary high-entropy password, revoke sessions as in Runbook B, require
  immediate login and change of password, then delete/disable the temporary credential. This
  is intentionally not scripted in the application and must be treated as an incident.
  Prefer implementing a proper one-time password-reset token flow (hashed, single-use, short
  TTL) as a future enhancement instead of repeating manual resets.

## Preventive measures and future work

- Encourage enrolling **at least two passkeys** on separate devices and keeping the TOTP
  secret in a backup-capable authenticator. Passkey registration already supports multiple
  credentials per user (`excludeCredentials` prevents duplicate registration of the same
  credential).
- Add a self-service passkey management API (list/rename/delete own passkeys with a fresh
  step-up) and self-service TOTP re-enrollment using an alternative factor with step-up.
- Add single-use, hashed recovery codes generated at enrollment and displayed once (similar
  to API keys), usable only for step-up or 2FA reset, never for silent password reset.
- Add a dual-control break-glass admin tool that requires two operators' credentials, writes an
  audit event through `appendAudit`, and is rate-limited/alerted.
- Implement optional email magic links / password reset with hashed single-use tokens if the
  product needs them (listed as optional extras in the syllabus).
- Signing-key rotation runbook (not implemented): publish new public JWK alongside old in
  JWKS, sign new tokens with new `kid`, retire old key after max token TTL and after ensuring
  all checkpoints verify under a trusted key set, then re-anchor.

## Related documents

- [Threat model](threat-model.md)
- [ADR 0005 — Passkeys, TOTP and step-up](adr/0005-passkeys-totp-stepup.md)
- [Audit chain migration plan](audit-chain-migration.md)
