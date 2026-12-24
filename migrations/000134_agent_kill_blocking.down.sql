-- Same lock_timeout rationale as the up migration. The choice is dropped: a host that was switched
-- follows its own setting again from the next trace policies it gets.
SET lock_timeout = '5s';

ALTER TABLE agents
    DROP COLUMN IF EXISTS kill_blocking;

RESET lock_timeout;
