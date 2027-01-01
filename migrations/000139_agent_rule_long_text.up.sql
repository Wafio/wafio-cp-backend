-- Whether a WAF agent reads a long request head or field with a rule's regex past the request's regex
-- budget. The dry run of a custom rule answers as the agent of the app does.
--
-- agents.rule_long_text
--                       TRUE  it does (Hello feature rule_long_text);
--                       FALSE the agent said Hello without it, so it is older and stops at the budget;
--                       NULL  unknown: it never connected, or it is a host agent.
--                       Written on every connect, like script_rules (000116).
--
-- The ALTER is metadata-only. lock_timeout bounds a wait behind a long reader the same way as 000127
-- (rerun is safe: IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS rule_long_text BOOLEAN;

RESET lock_timeout;
