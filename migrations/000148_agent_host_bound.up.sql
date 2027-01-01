-- How an agent came to its host (agents.host_id).
--
-- agents.host_bound     TRUE  a host key or an enrolled certificate put it there: revoking or
--                             deleting the host ends the agent;
--                       FALSE only its hostname did, which groups it in the dashboard: revoking or
--                             deleting the host takes the link away and leaves the agent;
--                       NULL  linked before this column; the next Hello makes it TRUE with the host
--                             key and FALSE without.
--
-- The ALTER is metadata-only and the UPDATE writes one row for each enrolled credential. lock_timeout
-- bounds a wait behind a long reader (rerun is safe).
SET lock_timeout = '5s';

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS host_bound BOOLEAN;

UPDATE agents a SET host_bound = true
  FROM mtls_credentials c
 WHERE c.host_id IS NOT NULL AND c.project_id = a.project_id AND c.agent_name = a.name
   AND c.host_id = a.host_id
   AND c.agent_kind = CASE WHEN COALESCE(a.kind, 'waf') = 'waf' THEN 'waf' ELSE 'host' END
   AND a.deleted_at IS NULL AND a.host_bound IS NOT TRUE;

RESET lock_timeout;
