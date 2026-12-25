# ADR 0007 — Hash-chained audit log with externally stored signed checkpoints

- **Status**: Accepted
- **Date**: 2026-12-25

## Context

Stage 6 requires a tamper-evident audit log: hash chaining with a plan for existing rows,
an advisory lock so concurrent writers cannot fork the chain, signed checkpoints stored
outside the database, and `GET /audit-logs/verify` restricted to admins/auditors. The
verifier must detect changed rows, deleted rows and a rewritten chain. PostgreSQL offers
transactions, JSONB, advisory locks and sequences; signing uses the existing ES256 key.

## Decision

### Hash chain

- `audit_logs` keeps all existing payload columns and gains `seq BIGINT NOT NULL UNIQUE`,
  `prev_hash TEXT`, `hash TEXT` (migration `006`). Existing rows are numbered in
  `(created_at, id)` order and the sequence `audit_logs_seq_seq` is set to `MAX(seq)+1`
  (or 1 when empty). `seq` is a global monotonic sequence across all organizations.
- Every append (`appendAudit`) runs inside a transaction (the caller's transaction for
  business mutations, or its own for standalone events) and takes
  `pg_advisory_xact_lock(741852963)` **before** reading the current head, so the head read,
  sequence allocation, hash computation and insert are serialized across all writers and
  service instances. The lock releases on commit/rollback; a failed business transaction
  leaves no audit row and consumes no `seq` (sequence values are non-transactional, but
  gaps are harmless and the chain links by stored hashes/prev_hash, not by `seq ± 1`).
- Hash payload is canonicalized deterministically:
  `hash = sha256Hex(prev_hash + "\n" + canonicalJson(payload))` where `canonicalJson` sorts
  object keys recursively (JSON arrays keep order) and `payload` is
  `{seq, org_id, actor_type, actor_id, action, resource_type, resource_id, metadata, ip,
  user_agent, created_at}`. `metadata` is normalized by a JSON round-trip and `created_at` is
  `new Date(created_at).toISOString()` (UTC, millisecond precision) so the value hashed at
  append time is identical to the value re-read from PostgreSQL `JSONB`/`TIMESTAMPTZ`. The
  first row's `prev_hash` is 64 zeros (`GENESIS_HASH`).
- `audit_logs.org_id` has no `ON DELETE` action so audit rows survive organization deletion.

### Existing rows / migration plan

- Migration adds columns nullable so it can run online-ish; startup
  `ensureAuditChainReady()` takes the advisory lock and backfills `prev_hash`/`hash` for rows
  where either is NULL, in `seq` order, chained from the last already-hashed row (or genesis).
  It is idempotent and runs before the server listens.
- Upgrade procedure (also in `docs/audit-chain-migration.md`): stop old writers, deploy/start
  the new version (migrate + backfill), then immediately create a checkpoint as owner/admin or
  via the CLI (`POST /audit-logs/checkpoint`; `npm run audit:checkpoint` from source, or
  `npm run audit:checkpoint:prod` / `node dist/cli/checkpoint.js` in the runtime image) and run
  verify. The startup
  routine deliberately does **not** auto-anchor a non-empty pre-existing table, because
  creating a first checkpoint over arbitrary existing rows would bless whatever is there; an
  explicit operator checkpoint after the backfill is the trust event. Fresh databases get a
  genesis checkpoint over seq 0 automatically before traffic.

### Checkpoints

- A checkpoint is a compact JWS signed with ES256 (`kid` in protected header) whose payload is
  `{typ: "sentinel-audit-checkpoint", seq, hash, createdAt}`. It is stored as
  `CHECKPOINT_DIR/checkpoint-<seq padded to 20 digits>.json` (tmp file + atomic rename) —
  outside PostgreSQL, git-ignored, in the `sentinel-data` volume in Compose.
- Checkpoints anchor a prefix: new audit rows after a checkpoint are expected. Only the
  latest sequence-numbered checkpoint file is verified; earlier files remain as history.
- On first start with an empty audit log and no checkpoint files, a genesis checkpoint
  `{seq: 0, hash: "000…0"}` is created. If checkpoint files already exist or the table is
  non-empty, startup does not create or overwrite checkpoints.
- `POST /audit-logs/checkpoint` requires `audit:checkpoint` (owner/admin; org-scoped if
  `?orgId=` given). The checkpoint is created, then `audit.checkpoint_created` is appended and
  audited, advancing the head one row past the anchor (expected). CLI `npm run audit:checkpoint`
  creates a checkpoint without the extra API audit row.

### Verification

`GET /audit-logs/verify` (roles with `audit:verify`: owner, admin, auditor; org-scoped when
`?orgId=`; unauthenticated 401, developer 403) runs `verifyAuditChain`:

1. Read all rows ordered by `seq` and walk them, recomputing each row's hash from its stored
   `prev_hash` and payload; report `hash_mismatch` if different.
2. Check each row's `prev_hash` equals the previous stored `hash` (genesis for first); report
   `prev_hash_mismatch`.
3. Rows with NULL `prev_hash`/`hash` → `unhashed_row`.
4. Verify the latest checkpoint file exists (`checkpoint_missing`), its JWS signature/kid/
   payload fields match the file record (`checkpoint_signature_invalid`), the checkpointed row
   still exists (`checkpoint_row_missing`) with matching hash (`checkpoint_hash_mismatch`).

The endpoint always returns HTTP 200 with `{ok, checkedRows, chainHead, checkpoint, errors}`
for authorized callers; callers must inspect `ok`. This makes verification results easy to
consume and test, and errors are structured.

## Consequences

- Positive: any single-row change, deletion, reordering, or full chain recomputation is
  detected against the external signed checkpoint. Writes are linearized across instances.
  Verification is pure SQL + JWS and easy to automate/monitor.
- Trade-offs:
  - Serializing all audit appends on one advisory lock reduces write throughput under heavy
    concurrency; acceptable for this service, could be partitioned per org with a global
    Merkle tree later.
  - An attacker with write access to both the DB and the checkpoint directory (or host root)
    can roll back to an older consistent snapshot; protecting against that needs off-host/WORM
    checkpoint shipping (documented residual risk).
  - Deleting the newest checkpoint files makes verification fall back to an older valid
    checkpoint; the verifier does not know how many checkpoints "should" exist.
  - `created_at` is formatted with millisecond precision; rows must be stored/read at that
    precision (PostgreSQL `timestamptz` default is microseconds; values generated by JS are
    millisecond-precise; backfilled legacy rows with microsecond `created_at` are hashed after
    `.toISOString()` millisecond rounding and verified the same way).
  - `seq` gaps can occur on rolled-back transactions; verification does not require contiguous
    integers, only hash linkage and monotonically increasing order.
- Alternatives considered: per-org chains (harder global anchoring, more checkpoints);
  Merkle tree (stronger inclusion proofs, more complexity than the syllabus needs); HMAC
  checkpoints (verifier would need a shared secret; asymmetric ES256 lets auditors verify
  with the public key); checkpoints stored in a DB table (attacker with DB write access could
  rewrite them; rejected).

## References

`migrations/006_audit_chain.sql`, `src/audit/chain.ts`, `src/audit/checkpoint.ts`,
`src/audit/verify.ts`, `src/audit/routes.ts`, `src/util/canonical-json.ts`,
`src/cli/checkpoint.ts`, `tests/stage6-audit-chain.test.ts`,
`docs/audit-chain-migration.md`.
