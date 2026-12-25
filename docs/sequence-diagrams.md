# Sequence Diagrams

All diagrams are Mermaid; they render on GitHub/GitLab and in editors with Mermaid support.

## 1. Registration, login and refresh rotation

```mermaid
sequenceDiagram
    autonumber
    actor U as User / Browser
    participant A as IAM Auth
    participant PG as PostgreSQL
    participant R as Redis

    U->>A: POST /auth/register {email, password (>=12), displayName}
    A->>A: Zod validation + normalize email
    A->>PG: SELECT existing email
    A->>A: Argon2id hash (19 MiB, t=2, p=1)
    A->>PG: BEGIN; INSERT users; INSERT audit_logs(auth.register) under advisory lock; COMMIT
    A-->>U: 201 {user}

    U->>A: POST /auth/login {email, password}
    A->>R: GET auth:login:fail:<email> (limit check)
    A->>PG: SELECT user by lower(email)
    A->>A: Argon2id verify (dummy hash if unknown)
    alt invalid credentials
        A->>R: Lua INCR + EXPIRE on failure counter
        A-->>U: 401 invalid_credentials
    else valid
        A->>PG: SELECT TOTP enabled? / consume TOTP code if required
        A->>R: DEL failure counter
        A->>PG: BEGIN; INSERT sessions; INSERT refresh_tokens(sha256); INSERT audit_logs(auth.login); COMMIT
        A->>A: Sign ES256 access token (sid, amr, auth_time, 15 min)
        A-->>U: 200 {accessToken, expiresIn, amr, user} + Set-Cookie sentinel_rt (HttpOnly, SameSite=Strict, Path=/auth)
    end

    U->>A: POST /auth/refresh (Cookie sentinel_rt)
    A->>A: arrivedAt = now; hash cookie value
    A->>PG: BEGIN; SELECT refresh_token FOR UPDATE; SELECT session FOR UPDATE
    A->>PG: verify token unused, unrevoked, unexpired, session active
    A->>PG: INSERT new refresh_token(parent_id); UPDATE old SET used_at, replaced_by_id; UPDATE session last_used_at; INSERT audit_logs(auth.refresh); COMMIT
    A-->>U: 200 {new accessToken} + Set-Cookie new refresh token
```

## 2. Concurrent refresh (two tabs) and reuse detection

```mermaid
sequenceDiagram
    autonumber
    actor T as Two browser tabs
    participant A as IAM /auth/refresh
    participant PG as PostgreSQL
    participant R as Redis
    participant AU as audit_logs

    par Tab 1 and Tab 2 send the same refresh token R1
        T->>A: POST /auth/refresh (R1) [arrivedAt=t0]
    and
        T->>A: POST /auth/refresh (R1) [arrivedAt=t1]
    end

    Note over A,PG: Transactions serialize on SELECT ... FOR UPDATE of R1 / session
    A->>PG: Tab 1: R1 unused -> rotate to R2 (R1.used_at=t0, replaced_by=R2), audit auth.refresh, commit
    A-->>T: 200 + Set-Cookie R2

    A->>PG: Tab 2: R1 already used. Load replacement R2
    alt R2 active AND arrivedAt <= R1.used_at + concurrency window (100 ms)
        A-->>T: 409 refresh_in_progress (no revocation; retry with R2)
    else token reused later, or replacement already used/revoked
        A->>PG: UPDATE sessions SET revoked_at, revoked_reason='refresh_token_reuse'
        A->>PG: UPDATE all refresh_tokens in session SET revoked_at
        A->>PG: INSERT audit_logs(auth.refresh_reuse_detected, severity=high)
        A->>R: SET auth:blocklist:sid:<session> EX accessTtl+60
        A-->>T: 401 refresh_token_reuse + clear cookie
    end
```

A replay of an older family member after rotation chain `R1 -> R2 -> R3` (for example sending
`R1` again after `R2` and `R3` exist) is outside the concurrency window and revokes the family.

## 3. Passkey login and step-up for a risky Production delete

```mermaid
sequenceDiagram
    autonumber
    actor U as User / Browser
    participant A as IAM Auth
    participant R as Redis
    participant PG as PostgreSQL
    participant D as Passkey authenticator

    Note over U,A: Enrolment (authenticated session)
    U->>A: POST /auth/passkeys/register/options
    A->>R: SET webauthn:reg:<userId>:<challenge> EX 300
    A-->>U: options {challenge, rp, pubKeyCredParams, ...}
    U->>D: navigator.credentials.create(options)
    D-->>U: attestation (clientDataJSON, attestationObject)
    U->>A: POST /auth/passkeys/register/verify {credential, name}
    A->>R: GETDEL challenge
    A->>A: verifyRegistrationResponse(origin, rpID, UV required)
    A->>PG: INSERT webauthn_credentials(public_key, credential_id, counter...); audit auth.passkey_registered
    A-->>U: 201 {id, name}

    Note over U,A: Login
    U->>A: POST /auth/passkeys/login/options {email}
    A->>R: SET webauthn:login:<challenge> {userId} EX 300
    A-->>U: options {challenge, allowCredentials}
    U->>D: navigator.credentials.get(options)
    D-->>U: assertion (authenticatorData, signature, clientDataJSON)
    U->>A: POST /auth/passkeys/login/verify {email, credential}
    A->>R: GETDEL challenge
    A->>PG: BEGIN; SELECT credential FOR UPDATE
    A->>A: verifyAuthenticationResponse + counter must increase if nonzero
    alt sign count regression
        A->>PG: ROLLBACK; audit auth.passkey_sign_count_rejected (high)
        A-->>U: 401 sign_count_regression
    else ok
        A->>PG: UPDATE counter; INSERT session + refresh token (amr=['passkey']); audit auth.login; COMMIT
        A-->>U: 200 {accessToken (amr:['passkey'], auth_time)}, Set-Cookie refresh
    end

    Note over U,PG: Risky action (fresh login from above)
    U->>A: DELETE /resources/<productionProjectId> (Bearer token, auth_time=t0)
    A->>A: requirePermission(resource:delete) -> owner
    A->>A: resource.is_production -> enforceStepUp: now - auth_time <= 300?
    alt stale auth_time
        A-->>U: 403 step_up_required {max_age_seconds: 300}
        U->>A: POST /auth/step-up {password or totpCode}
        A->>PG: Verify factor; INSERT audit_logs(auth.step_up)
        A->>PG: UPDATE sessions SET auth_time=now, amr=...
        A-->>U: 200 fresh access token (new auth_time)
        U->>A: DELETE /resources/<productionProjectId> (fresh token)
    end
    A->>PG: BEGIN; DELETE resource; audit resource.deleted_production; COMMIT
    A-->>U: 200 {deleted:true}
```

## 4. API key request through the gateway to Billing

```mermaid
sequenceDiagram
    autonumber
    actor P as Program
    participant G as IAM Gateway (/gateway/:service/*)
    participant R as Redis
    participant PG as PostgreSQL
    participant B as Billing (private network)
    participant J as IAM JWKS

    P->>G: GET /gateway/billing/charges<br/>Authorization: Bearer sk_... (or X-API-Key)<br/>X-Sentinel-Org-Id: evil (forged)
    G->>G: Parse service slug + validate path segments (no encoded . / .. / slash)
    G->>PG: SELECT api_keys WHERE key_hash = sha256(token)
    alt missing / unknown / revoked / expired
        G->>PG: INSERT audit_logs(gateway.request_blocked, reason, keyPrefix)
        G-->>P: 401/404 JSON error
    else key active
        G->>PG: SELECT gateway_services WHERE slug = 'billing'
        G->>G: required scope = billing:read for GET, billing:write otherwise
        alt scope missing
            G->>PG: audit gateway.request_blocked (insufficient_scope)
            G-->>P: 403 insufficient_scope
        else scope ok
            G->>R: EVAL sliding-window Lua (ZREMRANGEBYSCORE, ZCARD, ZADD, PEXPIRE)
            alt over limit
                G->>PG: audit gateway.request_blocked (rate_limited)
                G-->>P: 429 rate_limited + Retry-After
            else allowed
                G->>G: Sign X-Sentinel-Identity (ES256, aud=billing, 30 s, org_id, key_id, scopes)
                G->>G: Strip client X-Sentinel-*, Forwarded, Authorization, X-API-Key, Cookie, hop-by-hop
                G->>PG: UPDATE api_keys.last_used_at
                G->>B: HTTP request + X-Sentinel-Identity (no API key, no cookies)
                B->>J: GET /.well-known/jwks.json (cached)
                B->>B: jwtVerify(ES256, kid, iss=sentinel-iam, aud=billing, exp, token_use=gateway_identity)
                alt invalid identity or extra X-Sentinel-* header
                    B-->>G: 401 invalid_identity / 400 unexpected_sentinel_headers
                else valid
                    B-->>G: 200 {charges, identity}
                end
                G-->>P: Stream upstream status, headers, body
            end
        end
    end
```

## 5. Audit chain append, signed checkpoint and verification

```mermaid
sequenceDiagram
    autonumber
    actor Adm as Owner / Admin / Auditor
    participant A as IAM
    participant PG as PostgreSQL
    participant FS as Checkpoint dir (outside DB)

    Note over A,PG: Audited append (caller's transaction for business mutations, own transaction for standalone events)
    A->>PG: SELECT pg_advisory_xact_lock(741852963)
    A->>PG: SELECT hash FROM audit_logs ORDER BY seq DESC LIMIT 1
    A->>PG: SELECT nextval('audit_logs_seq_seq')
    A->>A: hash = sha256(prev_hash + "\n" + canonical_json(payload))
    A->>PG: INSERT audit_logs (seq, prev_hash, hash, payload...)
    A->>PG: COMMIT (releases advisory lock)

    Adm->>A: POST /audit-logs/checkpoint (role with audit:checkpoint)
    A->>PG: Under advisory lock read head {seq, hash}
    A->>A: Sign JWS ES256 (kid) payload {typ:"sentinel-audit-checkpoint", seq, hash, createdAt}
    A->>FS: Atomic write checkpoint-<20-digit-seq>.json (tmp + rename)
    A->>PG: Append audit_logs(audit.checkpoint_created) -> seq advances past checkpoint
    A-->>Adm: 201 {checkpoint}

    Adm->>A: GET /audit-logs/verify (role with audit:verify)
    A->>PG: SELECT * FROM audit_logs ORDER BY seq ASC
    A->>FS: Read latest checkpoint file
    A->>A: jwtVerify(checkpoint JWS, ES256, kid, payload matches record)
    loop each audit row
        A->>A: recompute hash with canonical JSON; compare stored hash and prev_hash linkage
    end
    A->>A: compare signed checkpoint hash/seq with stored row (anchor)
    A-->>Adm: 200 {ok, checkedRows, chainHead, checkpoint{signatureValid}, errors[]}
```
