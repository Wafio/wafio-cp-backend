-- Whether a WAF agent takes the two keys of apps.proxy_config about what a client says of itself (the
-- keys need no column).
--
-- agents.fingerprint_headers  Hello feature fingerprint_headers, key fingerprint_headers_any_peer. An
--                             agent without it reads the JA4 and JA3 headers from any client of an app
--                             it does not serve over TLS.
-- agents.crawler_addresses    Hello feature crawler_addresses, key verify_crawler_addresses. An agent
--                             without it lets a crawler of the allowlist through by its User-Agent.
--
-- TRUE  the agent takes the key; FALSE it said Hello without the feature; NULL unknown: it never
-- connected, or it is a host agent. Written on every connect, like the edge columns (000127).
--
-- The ALTER is metadata-only. lock_timeout bounds a wait behind a long reader the same way as 000127
-- (rerun is safe: IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS fingerprint_headers BOOLEAN,
    ADD COLUMN IF NOT EXISTS crawler_addresses BOOLEAN;

RESET lock_timeout;
