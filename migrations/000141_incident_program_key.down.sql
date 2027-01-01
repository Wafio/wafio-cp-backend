-- One unresolved incident for each process name again. Of those that differ only in the path, the worst one
-- stays (the highest severity, then open before acknowledged, then the latest); the others are resolved by
-- the system.
SET lock_timeout = '5s';

UPDATE host_incidents h SET status = 'resolved', resolved_at = now(), resolved_by = 'auto', updated_at = now()
  FROM (SELECT id, row_number() OVER (PARTITION BY project_id, agent_id, technique_id, comm
                 ORDER BY severity DESC, (status = 'open') DESC, last_seen_at DESC, id) AS n
          FROM host_incidents WHERE status <> 'resolved') d
 WHERE h.id = d.id AND d.n > 1;

CREATE UNIQUE INDEX IF NOT EXISTS host_incidents_active_key
    ON host_incidents (project_id, agent_id, technique_id, comm)
    WHERE status <> 'resolved';
DROP INDEX IF EXISTS host_incidents_active_program;

RESET lock_timeout;
