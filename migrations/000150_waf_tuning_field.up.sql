-- What a WAF agent says an exemption for a field can name (fields 31 and 32 of its decision event).
--
-- waf_decisions.tuning_components  the fields of the request body: json:<pointer>, form:<name> or
--                                  multipart:<name>. The place only, never the value.
-- waf_decisions.tuning_engines     the engine keys that refuse these fields.
--
-- NULL on both: the agent did not work it out, or it is older. Nullable, no default: metadata-only ALTERs
-- that rewrite no chunk, compressed or not. lock_timeout bounds the wait behind a long reader, as in 000138.
-- A rerun is safe (IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE waf_decisions ADD COLUMN IF NOT EXISTS tuning_components TEXT[];
ALTER TABLE waf_decisions ADD COLUMN IF NOT EXISTS tuning_engines TEXT[];

RESET lock_timeout;
