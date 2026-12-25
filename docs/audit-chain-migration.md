# Audit Chain Migration Plan (Existing Rows)

This plan upgrades a Sentinel IAM database that already contains rows in `audit_logs` from an
earlier version (without `seq`, `prev_hash` or `hash`) to the tamper-evident chain.

## Summary

- `migrations/006_audit_chain.sql` adds `seq BIGINT`, `prev_hash TEXT`, `hash TEXT` as
  nullable columns, a sequence `audit_logs_seq_seq`, a unique constraint on `seq` and an index.
- Existing rows are numbered deterministically in `(created_at ASC, id ASC)` order via
  `row_number()`, then the sequence is positioned at `MAX(seq) + 1` (or 1 for an empty table).
- Hash backfill is performed by the application at startup in `ensureAuditChainReady()`
  under the same transaction-scoped advisory lock (`741852963`) used by normal appends.
  It hashes unhashed rows in `seq` order, starting from the last existing hashed row (or the
  genesis hash `000…0`), using the canonical JSON rules in `src/audit/chain.ts`.
- Fresh databases need nothing special: startup creates the genesis checkpoint over an empty
  log. Existing databases must have a first checkpoint created explicitly **after** backfill
  so the historical rows are anchored. `ensureGenesisCheckpoint` refuses to auto-anchor a
  non-empty pre-existing table; that trust decision belongs to an operator.

## Hash format

For each row:

```
payload = {
  seq, org_id, actor_type, actor_id, action, resource_type, resource_id,
  metadata,          // normalized with JSON.parse(JSON.stringify(...))
  ip, user_agent,
  created_at         // new Date(created_at).toISOString(): UTC, millisecond precision
}
hash = sha256_hex(prev_hash + "\n" + canonical_json(payload))
```

`canonical_json` sorts object keys recursively and preserves array order. Because existing
rows' `metadata` lives in `JSONB` (which normalizes key order/whitespace) and `created_at`
lives in `TIMESTAMPTZ` (microsecond precision possible), both hashing and verification derive
the payload from the values as returned by PostgreSQL (`.toISOString()` rounds/truncates to
milliseconds consistently at both times). Once written, the stored `hash` is what the chain
links to; verification recomputes from current stored fields, so any subsequent change to a
hashed column is detected.

## Upgrade procedure

1. **Back up** PostgreSQL and (if present) the checkpoint directory.
2. **Quiesce old writers.** Stop old IAM instances or put them behind maintenance. Old code
   inserts audit rows without `prev_hash`/`hash`/chained `seq`; a writer running concurrently
   with backfill could insert unhashed rows after the backfill scan. (The advisory lock only
   serializes code that takes it; old code does not. Migration `006` itself should not run
   while old writers are inserting without a coordinated stop.)
3. **Deploy the new version.** With Compose: `docker compose up --build -d`; on bare metal:
   run `npm run migrate:prod` (or let the Docker CMD run migrations) then start
   `node dist/server.js`. Startup:
   - applies migration `006` (column additions, seq numbering, sequence position);
   - takes advisory lock `741852963`, backfills `prev_hash`/`hash` for all rows where either
     is NULL, in `seq` order;
   - skips genesis checkpoint creation because audit rows exist (or because checkpoint files
     are already present);
   - seeds the `billing` gateway service row.
   Backfill is idempotent: a crash mid-way leaves some NULL rows and the next start completes
   them from the last hashed row. Already-hashed rows are never rewritten.
4. **Anchor the backfilled history immediately.** While the service is up (no old writers),
   create a checkpoint:
   - HTTP: `POST /audit-logs/checkpoint` with an Owner/Admin access token (or an existing
     account's token obtained through normal login), or
   - Local source checkout: `npm run audit:checkpoint` (runs `tsx src/cli/checkpoint.ts`).
   - Docker Compose runtime image (production deps + `dist/` only):
     `docker compose exec iam npm run audit:checkpoint:prod` or
     `docker compose exec iam node dist/cli/checkpoint.js`.
   - The CLI uses `DATABASE_URL`, `CHECKPOINT_DIR` and the signing key directory; inside
     Compose it inherits the `iam` service environment and sees the same `sentinel-data`
     volume (keys + checkpoints) as the running server.
   This signs the current chain head and writes `checkpoint-<seq>.json` outside the database.
5. **Verify.** Call `GET /audit-logs/verify` with an Owner/Admin/Auditor token; expect
   `{"ok": true, "errors": [], "checkpoint": {"signatureValid": true, ...}}`. A
   `checkpoint_missing` error before step 4 is expected on a legacy upgrade.
6. **Re-enable traffic** and monitor `audit_logs` for any rows where `hash IS NULL` (should be
   zero). New appends are hashed transactionally under the advisory lock.

For a database with no existing audit rows (fresh start), only steps 3 and 5 are needed:
startup creates the genesis checkpoint over `{seq: 0, hash: 000…0}`.

## Rollback

- Application rollback before any new-version writes: the schema additions are nullable and
  backwards compatible; old code ignores them. Existing chain state remains; a later upgrade
  resumes backfill.
- Rolling back **after** new-version writes temporarily loses tamper evidence for new events:
  old code appends rows with `hash`/`prev_hash` NULL (the `seq` default still allocates numbers).
  If you later re-upgrade, `ensureAuditChainReady()` hashes those trailing NULL rows starting
  from the last hashed row, so the existing chain and any earlier checkpoint remain valid.
  Do not run old and new versions concurrently, and create a fresh checkpoint after
  re-upgrading. Prefer rolling forward; if rollback is unavoidable, keep writers quiesced and
  document the window.
- Schema down migration (`DROP COLUMN`/`DROP SEQUENCE`) is intentionally not provided because
  dropping the chain columns destroys audit evidence.

## Operational checks

- `SELECT count(*) FROM audit_logs WHERE hash IS NULL OR prev_hash IS NULL;` → expect 0.
- `GET /audit-logs/verify` on a schedule; alert on `ok: false`, `checkpoint_missing`, or a
  checkpoint sequence that does not advance as expected.
- Copy new `checkpoint-*.json` files off-host/WORM periodically. The verifier only checks the
  latest file present; off-host copies protect against host/volume rollback (see residual
  risks in `docs/threat-model.md`).
- Never edit or delete audit rows manually. If data repair is required, treat it as an
  incident: preserve the DB and checkpoint files for forensics, then re-baseline with a new
  checkpoint and document the gap.
