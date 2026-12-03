-- Same lock_timeout rationale as the up migration. Every chain goes back to escalating only.
SET lock_timeout = '5s';

ALTER TABLE correlation_rules DROP COLUMN IF EXISTS action;
