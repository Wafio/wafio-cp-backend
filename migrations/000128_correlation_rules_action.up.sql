-- The action of a correlation chain. escalate (every existing row) raises the completing event to CRITICAL at ingest,
-- as before; kill also has the host agents of the project stop the chain where it runs: they kill the process that
-- completes it, and where BPF-LSM denial is on they deny its last step.
--
-- A NOT NULL column with a constant default needs no table rewrite in PostgreSQL 11 and later; lock_timeout bounds the
-- wait for the short ACCESS EXCLUSIVE lock behind a long reader. Rerun is safe (IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE correlation_rules
    ADD COLUMN IF NOT EXISTS action TEXT NOT NULL DEFAULT 'escalate'
    CONSTRAINT correlation_rules_action_check CHECK (action IN ('escalate', 'kill'));
