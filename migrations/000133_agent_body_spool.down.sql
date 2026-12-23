-- Same lock_timeout rationale as the up migration. The setting of each app stays in apps.proxy_config;
-- only what the agents reported is dropped, and the next connect of a newer control plane writes it
-- again.
SET lock_timeout = '5s';

ALTER TABLE agents
    DROP COLUMN IF EXISTS body_spool;

RESET lock_timeout;
