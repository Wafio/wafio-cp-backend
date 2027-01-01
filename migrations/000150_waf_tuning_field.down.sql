-- Same lock_timeout rationale as the up migration. The stored decisions lose which fields an exemption can name.
SET lock_timeout = '5s';

ALTER TABLE waf_decisions DROP COLUMN IF EXISTS tuning_engines;
ALTER TABLE waf_decisions DROP COLUMN IF EXISTS tuning_components;

RESET lock_timeout;
