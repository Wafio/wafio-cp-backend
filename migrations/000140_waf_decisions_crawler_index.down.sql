-- Drops the crawler index (built by 000140 on a plain table, or by the
-- post-migration per-chunk step on a hypertable).
DROP INDEX IF EXISTS waf_decisions_crawler_app_recorded_at;
