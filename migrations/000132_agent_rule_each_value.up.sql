-- Whether a WAF agent applies each_value in a condition of a custom rule (the condition itself is in
-- waf_custom_rules.conditions, which needs no column).
--
-- agents.rule_each_value
--                       TRUE  the agent applies it (Hello feature rule_each_value);
--                       FALSE the agent said Hello without it, so it is older and reads the rule as if
--                             the key were absent;
--                       NULL  unknown: it never connected, or it is a host agent.
--                       Written on every connect, like script_rules (000116).
--
-- The ALTER is metadata-only. lock_timeout bounds a wait behind a long reader the same way as 000127
-- (rerun is safe: IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE agents
    ADD COLUMN IF NOT EXISTS rule_each_value BOOLEAN;

RESET lock_timeout;
