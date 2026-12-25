-- Stage 6: tamper-evident audit chain.
--
-- Existing rows plan:
--   1. Deployments stop/queue audit writers while this migration runs (the app takes the
--      same advisory lock during backfill, so an old writer could otherwise fork the chain).
--   2. Existing rows receive seq values in (created_at, id) order and keep them forever.
--   3. Backfill is performed by the chain-aware application under the advisory lock before
--      it starts serving (see src/audit/chain.ts ensureAuditChainReady). It hashes every row
--      with prev_hash/hash NULL using the canonical JSON rules shared by the verifier.
--   4. The operator immediately creates a signed checkpoint after the backfill
--      (POST /audit-logs/checkpoint as owner/admin, `npm run audit:checkpoint` from source,
--      or `npm run audit:checkpoint:prod` / `node dist/cli/checkpoint.js` in Docker) and runs
--      GET /audit-logs/verify. Startup intentionally does not auto-anchor a non-empty legacy
--      table. Rows written from then on are hashed transactionally in seq order.
CREATE SEQUENCE audit_logs_seq_seq;

ALTER TABLE audit_logs ADD COLUMN seq BIGINT;
ALTER TABLE audit_logs ADD COLUMN prev_hash TEXT;
ALTER TABLE audit_logs ADD COLUMN hash TEXT;

WITH ordered AS (
  SELECT id, row_number() OVER (ORDER BY created_at ASC, id ASC) AS rn
  FROM audit_logs
)
UPDATE audit_logs a
SET seq = ordered.rn
FROM ordered
WHERE a.id = ordered.id;

SELECT setval('audit_logs_seq_seq', COALESCE((SELECT MAX(seq) FROM audit_logs), 0) + 1, false);

ALTER TABLE audit_logs ALTER COLUMN seq SET DEFAULT nextval('audit_logs_seq_seq');
ALTER TABLE audit_logs ALTER COLUMN seq SET NOT NULL;
ALTER TABLE audit_logs ADD CONSTRAINT audit_logs_seq_unique UNIQUE (seq);

CREATE INDEX audit_logs_seq_idx ON audit_logs (seq);
