-- The search engine crawler warnings of an application: an index over the
-- decisions whose User-Agent names Googlebot or Bingbot, a small part of
-- the traffic. Without it the two queries read every recent decision of each
-- application that is listed.
--
-- Same two cases as 000089 (TimescaleDB is optional):
--
-- * Plain PostgreSQL: built here. ONE statement on purpose (golang-migrate
--   sends the file as one simple-protocol query = one implicit transaction).
--
-- * TimescaleDB hypertable: this file only emits a NOTICE; `wafio migrate up`
--   (and `serve --migrate`, `migrate fresh`) builds the index one chunk per
--   transaction right after the migrations while the schema version is
--   >= 140 (cmd/wafio/migrate_indexes.go). Other runners run it by hand,
--   off-peak:
--
--   CREATE INDEX IF NOT EXISTS waf_decisions_crawler_app_recorded_at
--       ON waf_decisions (app_id, recorded_at DESC)
--       WITH (timescaledb.transaction_per_chunk)
--       WHERE user_agent ~* 'googlebot|bingbot';
DO $crawler$
DECLARE
    is_hypertable boolean := false;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb') THEN
        SELECT EXISTS (
            SELECT 1 FROM timescaledb_information.hypertables
             WHERE hypertable_name = 'waf_decisions'
               AND hypertable_schema = current_schema())
          INTO is_hypertable;
    END IF;
    IF is_hypertable THEN
        RAISE NOTICE 'waf_decisions is a hypertable: index waf_decisions_crawler_app_recorded_at is built per chunk after the migrations (wafio migrate up)';
    ELSE
        CREATE INDEX IF NOT EXISTS waf_decisions_crawler_app_recorded_at
            ON waf_decisions (app_id, recorded_at DESC)
            WHERE user_agent ~* 'googlebot|bingbot';
    END IF;
END
$crawler$;
