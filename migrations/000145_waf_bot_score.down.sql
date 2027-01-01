-- Same lock_timeout rationale as the up migration. The stored decisions lose what the score said about them.
SET lock_timeout = '5s';

ALTER TABLE apps DROP COLUMN IF EXISTS bot_programs_seen;

ALTER TABLE agents DROP COLUMN IF EXISTS bot_score;

ALTER TABLE waf_decisions DROP COLUMN IF EXISTS signed_in;
ALTER TABLE waf_decisions DROP COLUMN IF EXISTS request_id;
ALTER TABLE waf_decisions DROP COLUMN IF EXISTS good_bot;
ALTER TABLE waf_decisions DROP COLUMN IF EXISTS bot_signs;
ALTER TABLE waf_decisions DROP COLUMN IF EXISTS bot_score;

RESET lock_timeout;
