-- The published addresses of the ready good bots, as the control plane last fetched them. A failed
-- fetch keeps the prefixes. stale: the last fetch is too old, as the bundles say it; changed_at moves
-- when the prefixes or stale change.
CREATE TABLE IF NOT EXISTS good_bot_ranges (
    list_id    TEXT PRIMARY KEY,
    prefixes   TEXT[] NOT NULL DEFAULT '{}',
    changed_at TIMESTAMPTZ,
    fetched_at TIMESTAMPTZ,
    checked_at TIMESTAMPTZ NOT NULL,
    last_error TEXT NOT NULL DEFAULT '',
    stale      BOOLEAN NOT NULL DEFAULT FALSE
);
