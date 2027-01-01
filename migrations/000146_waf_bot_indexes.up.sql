-- The bot card of an application, when each good bot was last seen, and the search by request ID. Both
-- indexes are partial: most requests have no points, no good bot and no request ID.
--
-- Same two cases as 000140 (TimescaleDB is optional):
--
-- * Plain PostgreSQL: built here. The DO block is ONE statement on purpose (golang-migrate sends the file
--   as one simple-protocol query = one implicit transaction).
--
-- * TimescaleDB hypertable: this file only emits a NOTICE; `wafio migrate up` (and `serve --migrate`,
--   `migrate fresh`) builds the indexes one chunk per transaction right after the migrations while the
--   schema version is >= 146 (cmd/wafio/migrate_indexes.go). Other runners run them by hand, off-peak:
--
--   CREATE INDEX IF NOT EXISTS waf_decisions_bot_app_recorded_at
--       ON waf_decisions (app_id, recorded_at DESC)
--       WITH (timescaledb.transaction_per_chunk)
--       WHERE bot_score >= 50 OR bot_signs LIKE '%check.%' OR good_bot IS NOT NULL;
--   CREATE INDEX IF NOT EXISTS waf_decisions_request_id
--       ON waf_decisions (request_id)
--       WITH (timescaledb.transaction_per_chunk)
--       WHERE request_id IS NOT NULL;
DO $bot$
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
        RAISE NOTICE 'waf_decisions is a hypertable: the bot indexes are built per chunk after the migrations (wafio migrate up)';
    ELSE
        CREATE INDEX IF NOT EXISTS waf_decisions_bot_app_recorded_at
            ON waf_decisions (app_id, recorded_at DESC)
            WHERE bot_score >= 50 OR bot_signs LIKE '%check.%' OR good_bot IS NOT NULL;
        CREATE INDEX IF NOT EXISTS waf_decisions_request_id
            ON waf_decisions (request_id)
            WHERE request_id IS NOT NULL;
    END IF;
END
$bot$;
