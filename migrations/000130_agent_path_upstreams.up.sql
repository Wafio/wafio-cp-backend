-- Whether a WAF agent sends the requests under some paths of an application to their own backends
-- (proxy_config.path_upstreams in apps.proxy_config, which needs no column).
--
-- agents.path_upstreams
--                       TRUE  the agent applies the list (Hello feature path_upstreams);
--                       FALSE the agent said Hello without it, so it is older than the list and would
--                             send those paths to the main backend;
--                       NULL  unknown: it never connected, or it is a host agent.
--                       Written on every connect, like the edge columns (000127).
--
-- The ALTER is metadata-only. lock_timeout bounds a wait behind a long reader the same way as 000127
-- (rerun is safe: IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS path_upstreams BOOLEAN;

RESET lock_timeout;
