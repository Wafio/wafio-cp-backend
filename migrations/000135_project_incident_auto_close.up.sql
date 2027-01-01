-- Whether the control plane resolves open runtime incidents of a project that had no new event for
-- 14 days. Off for existing and new projects until a member switches it on.
--
-- The ALTER is metadata-only. lock_timeout bounds a wait behind a long reader the same way as 000127
-- (rerun is safe: IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE projects
    ADD COLUMN IF NOT EXISTS incident_auto_close BOOLEAN NOT NULL DEFAULT false;

RESET lock_timeout;
