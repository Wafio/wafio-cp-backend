-- What the bot score of a WAF agent reports (Hello feature bot_score).
--
-- waf_decisions.bot_score   the points of the request. NULL: no sign counted, or an agent without the score.
-- waf_decisions.bot_signs   the signs of the request, as the agent wrote them (docs/agent-protocol.md).
-- waf_decisions.good_bot    the name of the good bot entry that matched.
-- waf_decisions.request_id  the ID on the block page or check page of the request.
-- waf_decisions.signed_in   true when the request carried a session cookie, NULL otherwise.
-- agents.bot_score          TRUE the agent scores requests, FALSE it said Hello without the feature, NULL unknown.
-- apps.bot_programs_seen    the refused programs a member has looked at. They raise no notice again.
--
-- Nullable, no default: metadata-only ALTERs that rewrite no chunk, compressed or not. lock_timeout bounds
-- the wait behind a long reader, as in 000138. A rerun is safe (IF NOT EXISTS).
SET lock_timeout = '5s';

ALTER TABLE waf_decisions ADD COLUMN IF NOT EXISTS bot_score INTEGER;
ALTER TABLE waf_decisions ADD COLUMN IF NOT EXISTS bot_signs TEXT;
ALTER TABLE waf_decisions ADD COLUMN IF NOT EXISTS good_bot TEXT;
ALTER TABLE waf_decisions ADD COLUMN IF NOT EXISTS request_id TEXT;
ALTER TABLE waf_decisions ADD COLUMN IF NOT EXISTS signed_in BOOLEAN;

ALTER TABLE agents ADD COLUMN IF NOT EXISTS bot_score BOOLEAN;

ALTER TABLE apps ADD COLUMN IF NOT EXISTS bot_programs_seen JSONB;

RESET lock_timeout;
