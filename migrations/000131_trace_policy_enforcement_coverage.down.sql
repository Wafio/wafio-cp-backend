-- Same lock_timeout rationale as the up migration. A policy set to 'full' reads as 'standard' again
-- after the next up.
SET lock_timeout = '5s';

ALTER TABLE ebpf_trace_policies
    DROP COLUMN IF EXISTS enforcement_coverage;

RESET lock_timeout;
