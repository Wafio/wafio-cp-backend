-- Same lock_timeout rationale as the up migration. Incidents closed while the setting was on stay
-- resolved.
SET lock_timeout = '5s';

ALTER TABLE projects
    DROP COLUMN IF EXISTS incident_auto_close;

RESET lock_timeout;
