SET lock_timeout = '5s';

ALTER TABLE host_incidents DROP COLUMN IF EXISTS exe_on_host;
ALTER TABLE host_incidents DROP COLUMN IF EXISTS exe_path;
ALTER TABLE host_security_events DROP COLUMN IF EXISTS exe_on_host;
ALTER TABLE host_security_events DROP COLUMN IF EXISTS exe_path;

RESET lock_timeout;
