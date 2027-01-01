-- Same lock_timeout rationale as the up migration. The settings of each app stay in apps.proxy_config;
-- only what the agents reported is dropped, and the next connect of a newer control plane writes it
-- again.
SET lock_timeout = '5s';

ALTER TABLE agents
    DROP COLUMN IF EXISTS fingerprint_headers,
    DROP COLUMN IF EXISTS crawler_addresses;

RESET lock_timeout;
