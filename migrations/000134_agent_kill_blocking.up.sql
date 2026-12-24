-- Whether Kill policies and kill chains of a host also block in the kernel (BPF-LSM), as chosen in
-- the dashboard.
--
-- agents.kill_blocking
--                       TRUE  on;
--                       FALSE off;
--                       NULL  nobody chose: the host follows its own setting. Every WAF agent is NULL.
--
-- The ALTER is metadata-only. lock_timeout bounds a wait behind a long reader the same way as 000127
-- (rerun is safe: IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS kill_blocking BOOLEAN;

RESET lock_timeout;
