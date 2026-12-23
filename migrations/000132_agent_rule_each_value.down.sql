-- Same lock_timeout rationale as the up migration. The conditions keep their each_value; only what the
-- agents reported is dropped, and the next connect of a newer control plane writes it again.
SET lock_timeout = '5s';

ALTER TABLE agents
    DROP COLUMN IF EXISTS rule_each_value;

RESET lock_timeout;
