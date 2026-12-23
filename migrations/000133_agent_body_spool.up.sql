-- Whether a WAF agent takes proxy_config.body_spool, the key in apps.proxy_config that keeps the long
-- request bodies of an application out of files (the key itself needs no column).
--
-- agents.body_spool
--                       TRUE  the agent writes long bodies to files and takes the key (Hello feature
--                             body_spool);
--                       FALSE the agent said Hello without it, so it writes no body to a file;
--                       NULL  unknown: it never connected, or it is a host agent.
--                       Written on every connect, like the edge columns (000127).
--
-- The ALTER is metadata-only. lock_timeout bounds a wait behind a long reader the same way as 000127
-- (rerun is safe: IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS body_spool BOOLEAN;

RESET lock_timeout;
