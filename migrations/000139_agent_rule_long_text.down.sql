-- Same lock_timeout rationale as the up migration. Only what the agents reported is dropped, and the
-- next connect of a newer control plane writes it again.
SET lock_timeout = '5s';

ALTER TABLE agents
    DROP COLUMN IF EXISTS rule_long_text;

RESET lock_timeout;
