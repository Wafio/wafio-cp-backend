-- agents.policy_choices    TRUE the WAF agent applies the policy choices of 2.4.0 (Hello feature policy_choices),
--                          FALSE it said Hello without the feature, NULL unknown until its next Hello.
--
-- Metadata-only. lock_timeout bounds a wait behind a long reader (rerun is safe).
SET lock_timeout = '5s';

ALTER TABLE agents ADD COLUMN IF NOT EXISTS policy_choices BOOLEAN;

RESET lock_timeout;
