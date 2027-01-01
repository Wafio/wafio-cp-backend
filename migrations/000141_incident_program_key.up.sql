-- One unresolved incident for each program path, not one for each process name. The path is in the index as
-- a digest, as it can be longer than an index row, and without the kernel's mark of a deleted file. Rows
-- without a path keep one incident by name. Only the unresolved rows are indexed. lock_timeout bounds the
-- wait behind a long reader, as in 000086. A rerun is safe.
SET lock_timeout = '5s';

CREATE UNIQUE INDEX IF NOT EXISTS host_incidents_active_program
    ON host_incidents (project_id, agent_id, technique_id, comm, md5(regexp_replace(COALESCE(exe_path,''), ' \(deleted\)$', '')))
    WHERE status <> 'resolved';
DROP INDEX IF EXISTS host_incidents_active_key;

RESET lock_timeout;
