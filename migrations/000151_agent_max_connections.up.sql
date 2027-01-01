-- The connection limit of a WAF agent as set in the dashboard. NULL means automatic: the agent takes
-- the number from the memory of its server, and its bundle carries none.
ALTER TABLE agents ADD COLUMN IF NOT EXISTS max_connections INTEGER;
