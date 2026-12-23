-- How far a trace policy reaches, whatever its action.
--
-- ebpf_trace_policies.enforcement_coverage
--                       'standard'  what the policy matched before the choice existed;
--                       'full'      also the same action done another way.
--                       Stored policies read 'standard', so an upgrade changes nothing.
--
-- The ALTER is metadata-only (constant default). lock_timeout bounds a wait behind a long reader
-- (rerun is safe: IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE ebpf_trace_policies
    ADD COLUMN IF NOT EXISTS enforcement_coverage TEXT NOT NULL DEFAULT 'standard'
        CHECK (enforcement_coverage IN ('standard', 'full'));

RESET lock_timeout;
