-- The path of the program of a runtime event, and of the event an incident shows. NULL = not sent (an older
-- agent, a process gone before it was read, or a row from before). exe_on_host: the program is the file at that
-- path on the host, runs in the host's mount namespace, and only root can change the file or a folder on the way.
-- Nullable, no default: a metadata-only ALTER that rewrites no chunk, compressed or not. One column in each
-- statement, as compressed hypertables need. lock_timeout bounds the wait behind a long reader, as in 000086.
-- A rerun is safe (IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE host_security_events ADD COLUMN IF NOT EXISTS exe_path TEXT;
ALTER TABLE host_security_events ADD COLUMN IF NOT EXISTS exe_on_host BOOLEAN;
ALTER TABLE host_incidents ADD COLUMN IF NOT EXISTS exe_path TEXT;
ALTER TABLE host_incidents ADD COLUMN IF NOT EXISTS exe_on_host BOOLEAN;

RESET lock_timeout;
