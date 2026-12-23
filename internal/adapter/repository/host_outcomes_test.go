package repository

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// The outcome updates of a batch: the last one of an event wins, one that finds no event or that the
// database refuses costs its own agent, and older events are updated a few per agent.
func TestDBOutcomeUpdatesOfABatch(t *testing.T) {
	pool, a, b := hostRowsDB(t)
	store := newHostEventStore(pool, nil, nil)
	defer store.Close()
	now := time.Now()
	event := func(id string, at time.Time) TraceEventRow {
		return TraceEventRow{EventID: id, EventTime: at, SeverityName: "critical", PID: 7, ProcessStartNS: "1"}
	}
	update := func(e TraceEventRow, outcome string) TraceEventRow {
		e.OutcomeUpdate, e.SignalOutcome = true, outcome
		return e
	}
	var batch []secWriteEntry
	add := func(agent string, events ...TraceEventRow) {
		for _, e := range events {
			batch = append(batch, secWriteEntry{agent, e})
		}
	}
	flush := func() {
		store.flushSecurityBatch(batch)
		batch = nil
	}
	first, legacy := event("first", now), event("", now.Add(time.Millisecond))
	old := func(i int) TraceEventRow { return event(fmt.Sprint("old", i), now.Add(-48*time.Hour)) }
	add(a, first, legacy)
	add(b, first, old(0))
	for i := range maxOldOutcomesPerAgent + 2 {
		add(a, old(i))
	}
	flush()

	add(a, update(first, "requested"), update(legacy, "accepted"), update(first, "accepted"), update(event("gone", now), "accepted"))
	errno := int32(-3)
	failure := update(first, "failed")
	failure.SignalError, failure.ActivityOutcome = &errno, "attempt"
	add(b, failure, update(old(0), "accepted"))
	for i := range maxOldOutcomesPerAgent + 2 {
		add(a, update(old(i), "accepted"))
	}
	flush()

	outcomes := func(agent string) map[string]string {
		rows, err := pool.Query(context.Background(), `SELECT event_id, signal_outcome FROM host_security_events WHERE agent_id = $1`, agent)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		got := map[string]string{}
		for rows.Next() {
			var id, outcome string
			if err := rows.Scan(&id, &outcome); err != nil {
				t.Fatal(err)
			}
			got[id] = outcome
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return got
	}
	want := map[string]string{"first": "accepted", "": "accepted"}
	for i := range maxOldOutcomesPerAgent + 2 {
		want[fmt.Sprint("old", i)] = "unknown"
		if i < maxOldOutcomesPerAgent {
			want[fmt.Sprint("old", i)] = "accepted"
		}
	}
	if got := outcomes(a); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("a: %v, want %v", got, want)
	}
	if got := outcomes(b); got["first"] != "failed" || got["old0"] != "accepted" {
		t.Errorf("b: %v", got)
	}
	var stored int32
	var activity string
	if err := pool.QueryRow(context.Background(), `SELECT signal_error, activity_outcome FROM host_security_events WHERE agent_id = $1 AND event_id = 'first'`, b).Scan(&stored, &activity); err != nil || stored != errno || activity != "attempt" {
		t.Errorf("signal error %d, activity %q: %v", stored, activity, err)
	}
	failed := func(agent string) uint64 { return store.ingestionCounter(agent).failed.Load() }
	if failed(a) != 3 || failed(b) != 0 {
		t.Errorf("failed counters %d and %d, want 3 (no such event, two over the bound) and 0", failed(a), failed(b))
	}

	// A time beyond what timestamptz holds stands in for a value the database refuses.
	add(a, update(event("first", time.Date(295000, 1, 1, 0, 0, 0, 0, time.UTC)), "requested"))
	add(b, update(first, "accepted"))
	flush()
	if got := outcomes(b); got["first"] != "accepted" || failed(a) != 4 || failed(b) != 0 {
		t.Errorf("beside a refused update: %v, failed %d and %d", got["first"], failed(a), failed(b))
	}
}

// An update of recent events must not decompress anything, however often its statement has run.
func TestDBOutcomeUpdatesLeaveCompressedChunksAlone(t *testing.T) {
	pool, agent, _ := hostRowsDB(t)
	ctx := context.Background()
	old := time.Now().Add(-72 * time.Hour)
	if _, err := pool.Exec(ctx, `INSERT INTO host_security_events (agent_id, event_time, event_id) SELECT $1, $2, 'old-' || g FROM generate_series(1, 100) g`, agent, old); err != nil {
		t.Fatal(err)
	}
	var chunk string
	if err := pool.QueryRow(ctx, `SELECT format('%I.%I', chunk_schema, chunk_name) FROM timescaledb_information.chunks
		WHERE hypertable_name = 'host_security_events' AND range_start <= $1 AND range_end > $1`, old).Scan(&chunk); err != nil {
		t.Skip("host_security_events is not a hypertable here: ", err)
	}
	if _, err := pool.Exec(ctx, `SELECT compress_chunk($1::text::regclass, true)`, chunk); err != nil {
		t.Skip("no compression here: ", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `SELECT decompress_chunk($1::text::regclass, true)`, chunk) })

	cfg := pool.Config()
	cfg.MaxConns = 1
	cfg.ConnConfig.RuntimeParams["timescaledb.max_tuples_decompressed_per_dml_transaction"] = "1"
	strict, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer strict.Close()
	store := newHostEventStore(strict, nil, nil)
	defer store.Close()

	event := TraceEventRow{EventID: "now", EventTime: time.Now(), SeverityName: "critical"}
	store.flushSecurityBatch([]secWriteEntry{{agent, event}})
	event.OutcomeUpdate = true
	for range 8 { // PostgreSQL considers a generic plan from the sixth run of a prepared statement
		store.flushSecurityBatch([]secWriteEntry{{agent, event}})
	}
	if n := store.ingestionCounter(agent).failed.Load(); n != 0 {
		t.Fatalf("%d updates failed beside a compressed chunk", n)
	}
	// A named statement would turn to a generic plan on a large table, which decompresses every chunk.
	var named int
	if err := strict.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_statements WHERE statement LIKE 'UPDATE host_security_events%'`).Scan(&named); err != nil || named != 0 {
		t.Fatalf("%d prepared update statements: %v", named, err)
	}
}
