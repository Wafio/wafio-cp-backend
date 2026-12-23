package repository

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Updates the full queue cannot take are counted as rejected, not waited for.
func TestOutcomeQueueCountsWhatItDrops(t *testing.T) {
	store := &HostEventStore{outCh: make(chan secWriteEntry, 3)}
	event, update := TraceEventRow{}, TraceEventRow{OutcomeUpdate: true}
	store.queueOutcomes([]secWriteEntry{{agentID: "a", e: event}, {agentID: "a", e: update}, {agentID: "a", e: update}, {agentID: "a", e: update}}, false)
	counter := store.ingestionCounter("a")
	if n, rejected, failed := len(store.outCh), counter.rejected.Load(), counter.failed.Load(); n != 1 || rejected != 2 || failed != 0 {
		t.Fatalf("%d updates queued, %d rejected and %d failed, want 1, 2 and 0", n, rejected, failed)
	}
}

// An outcome writer waiting for a database that does not answer holds up neither events nor Close.
func TestCloseDoesNotWaitForAHungOutcomeWriter(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // accepts in the backlog and never answers
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	pool, err := pgxpool.New(context.Background(), "postgres://wafio@"+ln.Addr().String()+"/wafio?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	written := make(chan struct{}, 8)
	var store *HostEventStore
	store = newHostEventStore(pool, func(batch []secWriteEntry) {
		store.queueOutcomes(batch, false)
		written <- struct{}{}
	}, nil)
	update := TraceEventRow{OutcomeUpdate: true, EventID: "e1", EventTime: time.Now()}
	for range 2 {
		if err := store.InsertSecurityEvents("a", []TraceEventRow{update}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-written:
		case <-time.After(3 * time.Second):
			t.Fatal("the security writer waited for an outcome update")
		}
	}
	start := time.Now()
	store.closeWithin(100 * time.Millisecond)
	if waited := time.Since(start); waited > 3*time.Second {
		t.Fatalf("Close took %v", waited)
	}
}

// An update runs only once the copy of its event is committed, the updates of one event stay in
// order, and Close writes what is still queued.
func TestDBOutcomeUpdatesFollowTheirEvent(t *testing.T) {
	pool, agent, _ := hostRowsDB(t)
	ctx := context.Background()
	drop := `DROP TRIGGER IF EXISTS test_slow_insert ON host_security_events`
	for _, sql := range []string{drop,
		`CREATE OR REPLACE FUNCTION test_slow_insert() RETURNS trigger LANGUAGE plpgsql AS
			$f$ BEGIN IF NEW.comm = 'slow' THEN PERFORM pg_sleep(0.3); END IF; RETURN NEW; END $f$`,
		`CREATE TRIGGER test_slow_insert BEFORE INSERT ON host_security_events FOR EACH ROW EXECUTE FUNCTION test_slow_insert()`,
	} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, drop) })
	store := newHostEventStore(pool, nil, nil)
	event := TraceEventRow{EventID: "slow", EventTime: time.Now(), SeverityName: "critical", Comm: "slow"}
	events := []TraceEventRow{event}
	for i := range int32(600) {
		update, n := event, i
		update.OutcomeUpdate, update.SignalError = true, &n
		events = append(events, update)
	}
	for _, part := range [][]TraceEventRow{events[:300], events[300:]} {
		if err := store.InsertSecurityEvents(agent, part); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()
	var last int32
	if err := pool.QueryRow(ctx, `SELECT signal_error FROM host_security_events WHERE agent_id = $1`, agent).Scan(&last); err != nil || last != 599 {
		t.Errorf("signal error %d, want that of the last update: %v", last, err)
	}
	if n := store.ingestionCounter(agent).failed.Load(); n != 0 {
		t.Errorf("%d updates failed", n)
	}
}

// Accounts take turns at the outcome writer, and what a turn has no time for is written in a later one.
func TestDBOutcomeUpdatesTakeTurns(t *testing.T) {
	pool, noisy, other := hostRowsDB(t)
	ctx := context.Background()
	drop := `DROP TRIGGER IF EXISTS test_slow_update ON host_security_events`
	for _, sql := range []string{drop,
		`CREATE OR REPLACE FUNCTION test_slow_update() RETURNS trigger LANGUAGE plpgsql AS
			$f$ BEGIN IF NEW.comm = 'slow' THEN PERFORM pg_sleep(0.05); END IF; RETURN NEW; END $f$`,
		`CREATE TRIGGER test_slow_update BEFORE UPDATE ON host_security_events FOR EACH ROW EXECUTE FUNCTION test_slow_update()`,
	} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, drop) })
	store := &HostEventStore{pool: pool, outCh: make(chan secWriteEntry, hostQueueRows)}
	store.owners.Store(noisy, "noisy")
	store.owners.Store(other, "other")
	var events, updates []secWriteEntry
	add := func(agent, comm string, i int) {
		// Over a minute apart, so that each update is a statement of its own.
		e := TraceEventRow{EventID: fmt.Sprint(i), EventTime: time.Now().Add(-time.Duration(i) * 61 * time.Second), SeverityName: "critical", Comm: comm}
		events = append(events, secWriteEntry{agentID: agent, e: e})
		e.OutcomeUpdate, e.SignalOutcome = true, "accepted"
		updates = append(updates, secWriteEntry{agentID: agent, e: e})
	}
	for i := range 50 {
		add(noisy, "slow", i) // 2.5 s of updates, over one turn's share
	}
	add(other, "quick", 0)
	store.flushSecurityBatch(events)
	store.queueOutcomes(updates, false)
	close(store.outCh)
	store.runOutcomeWriter()

	var stored, after int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE xmin::text::bigint >
			(SELECT xmin::text::bigint FROM host_security_events WHERE agent_id = $2))
		FROM host_security_events WHERE agent_id = $1 AND signal_outcome = 'accepted'`, noisy, other).Scan(&stored, &after); err != nil {
		t.Fatal(err)
	}
	if stored != 50 || after == 0 {
		t.Errorf("%d of 50 updates of the busy account stored, %d of them after the other account's", stored, after)
	}
	if n, held := store.ingestionCounter(noisy).failed.Load(), store.outShare.total(); n != 0 || held != 0 {
		t.Errorf("%d updates failed, %d still held", n, held)
	}
}

// The outcome updates of a batch: the last one of an event wins, and one that finds no event or that
// the database refuses costs its own agent.
func TestDBOutcomeUpdatesOfABatch(t *testing.T) {
	pool, a, b := hostRowsDB(t)
	store := &HostEventStore{pool: pool}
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
			batch = append(batch, secWriteEntry{agentID: agent, e: e})
		}
	}
	flush := func() {
		flushWithOutcomes(store, batch)
		batch = nil
	}
	first, legacy := event("first", now), event("", now.Add(time.Millisecond))
	old := func(i int) TraceEventRow { return event(fmt.Sprint("old", i), now.Add(-48*time.Hour)) }
	add(a, first, legacy)
	add(b, first, old(0))
	for i := range 6 {
		add(a, old(i))
	}
	for range 12 {
		add(b, event("repeated", now))
	}
	flush()

	add(a, update(first, "requested"), update(legacy, "accepted"), update(first, "accepted"), update(event("gone", now), "accepted"))
	errno := int32(-3)
	failure := update(first, "failed")
	failure.SignalError, failure.ActivityOutcome = &errno, "attempt"
	add(b, failure, update(old(0), "accepted"), update(event("repeated", now), "accepted"))
	for i := range 6 {
		add(a, update(old(i), "accepted"))
	}
	flush()
	var repeated int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM host_security_events WHERE agent_id = $1 AND event_id = 'repeated' AND signal_outcome = 'accepted'`, b).Scan(&repeated); err != nil || repeated != 10 {
		t.Errorf("one update changed %d rows, want 10: %v", repeated, err)
	}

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
	for i := range 6 {
		want[fmt.Sprint("old", i)] = "accepted"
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
	if failed(a) != 1 || failed(b) != 0 {
		t.Errorf("failed counters %d and %d, want 1 (no such event) and 0", failed(a), failed(b))
	}

	// A time beyond what timestamptz holds stands in for a value the database refuses.
	add(a, update(event("first", time.Date(295000, 1, 1, 0, 0, 0, 0, time.UTC)), "requested"))
	add(b, update(first, "accepted"))
	flush()
	if got := outcomes(b); got["first"] != "accepted" || failed(a) != 2 || failed(b) != 0 {
		t.Errorf("beside a refused update: %v, failed %d and %d", got["first"], failed(a), failed(b))
	}
}

// Updates of compressed events that lie further apart than one statement may decompress all arrive.
func TestDBOutcomeUpdatesOfCompressedEvents(t *testing.T) {
	pool, agent, _ := hostRowsDB(t)
	ctx := context.Background()
	old := time.Now().UTC().Truncate(24 * time.Hour).Add(-60 * time.Hour)
	if _, err := pool.Exec(ctx, `INSERT INTO host_security_events (agent_id, event_time, event_id)
		SELECT $1, $2::timestamptz + g * interval '1 second', 'old-' || g FROM generate_series(1, 5000) g`, agent, old); err != nil {
		t.Fatal(err)
	}
	strict := compressedAt(t, pool, old, "1500")
	store := &HostEventStore{pool: strict}
	var batch []secWriteEntry
	for _, g := range []int{1, 5000} {
		batch = append(batch, secWriteEntry{agentID: agent, e: TraceEventRow{OutcomeUpdate: true, SignalOutcome: "accepted", EventID: fmt.Sprint("old-", g), EventTime: old.Add(time.Duration(g) * time.Second)}})
	}
	flushWithOutcomes(store, batch)
	var updated int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM host_security_events WHERE agent_id = $1 AND signal_outcome = 'accepted'`, agent).Scan(&updated); err != nil || updated != 2 {
		t.Fatalf("%d events updated, want 2, %d counted failed: %v", updated, store.ingestionCounter(agent).failed.Load(), err)
	}
}

// An update whose event was found but that could not be written in the turn's time, because
// compressing the chunk holds writes back, goes back once. The held lock stands for a compression
// of 12 s against the writer's 10 s, both cut to a tenth.
func TestDBOutcomeUpdatesBehindALockGoBackOnce(t *testing.T) {
	pool, agent, _ := hostRowsDB(t)
	ctx := context.Background()
	store := &HostEventStore{pool: pool}
	event := TraceEventRow{EventID: "held", EventTime: time.Now(), SeverityName: "critical"}
	store.outCh = make(chan secWriteEntry, 1)
	store.flushSecurityBatch([]secWriteEntry{{agentID: agent, e: event}})
	update := event
	update.OutcomeUpdate, update.SignalOutcome = true, "accepted"
	hold := func() func() {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// The mode compression takes: rows can be read, not written.
		if _, err := tx.Exec(ctx, `LOCK TABLE host_security_events IN EXCLUSIVE MODE`); err != nil {
			t.Fatal(err)
		}
		return func() { _ = tx.Rollback(ctx) }
	}
	turn := func(batch []secWriteEntry) []secWriteEntry {
		for _, entry := range batch {
			store.outShare.take("", entry.agentID, 1, hostQueueRows)
		}
		return store.writeOutcomes(batch, time.Second)
	}
	stored := func() (outcome string) {
		if err := pool.QueryRow(ctx, `SELECT signal_outcome FROM host_security_events WHERE agent_id = $1`, agent).Scan(&outcome); err != nil {
			t.Fatal(err)
		}
		return outcome
	}

	release := hold()
	time.AfterFunc(1200*time.Millisecond, release)
	left := turn([]secWriteEntry{{agentID: agent, e: update}})
	if failed := store.ingestionCounter(agent).failed.Load(); len(left) != 1 || failed != 0 {
		t.Fatalf("%d updates left and %d failed behind the lock, want 1 and 0", len(left), failed)
	}
	if left = store.writeOutcomes(left, time.Second); len(left) != 0 || stored() != "accepted" {
		t.Fatalf("%d updates left, outcome %q after the lock", len(left), stored())
	}

	release = hold()
	defer release()
	left = turn([]secWriteEntry{{agentID: agent, e: update}})
	if left = store.writeOutcomes(left, time.Second); len(left) != 0 || store.ingestionCounter(agent).failed.Load() != 1 {
		t.Fatalf("%d updates left after a second turn behind the lock", len(left))
	}
	if held := store.outShare.total(); held != 0 {
		t.Errorf("%d updates still held", held)
	}
}

// compressedAt compresses the chunk of at and returns a pool of one connection that may decompress
// limit rows per statement.
func compressedAt(t *testing.T, pool *pgxpool.Pool, at time.Time, limit string) *pgxpool.Pool {
	t.Helper()
	ctx := context.Background()
	var chunk string
	if err := pool.QueryRow(ctx, `SELECT format('%I.%I', chunk_schema, chunk_name) FROM timescaledb_information.chunks
		WHERE hypertable_name = 'host_security_events' AND range_start <= $1 AND range_end > $1`, at).Scan(&chunk); err != nil {
		t.Skip("host_security_events is not a hypertable here: ", err)
	}
	if _, err := pool.Exec(ctx, `SELECT compress_chunk($1::text::regclass, true)`, chunk); err != nil {
		t.Skip("no compression here: ", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `SELECT decompress_chunk($1::text::regclass, true)`, chunk) })
	cfg := pool.Config()
	cfg.MaxConns = 1
	cfg.ConnConfig.RuntimeParams["timescaledb.max_tuples_decompressed_per_dml_transaction"] = limit
	strict, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(strict.Close)
	return strict
}

// An update of recent events must not decompress anything, however often its statement has run.
func TestDBOutcomeUpdatesLeaveCompressedChunksAlone(t *testing.T) {
	pool, agent, _ := hostRowsDB(t)
	ctx := context.Background()
	old := time.Now().Add(-72 * time.Hour)
	if _, err := pool.Exec(ctx, `INSERT INTO host_security_events (agent_id, event_time, event_id) SELECT $1, $2, 'old-' || g FROM generate_series(1, 100) g`, agent, old); err != nil {
		t.Fatal(err)
	}
	strict := compressedAt(t, pool, old, "1")
	store := &HostEventStore{pool: strict}

	event := TraceEventRow{EventID: "now", EventTime: time.Now(), SeverityName: "critical"}
	flushWithOutcomes(store, []secWriteEntry{{agentID: agent, e: event}})
	event.OutcomeUpdate = true
	for range 8 { // PostgreSQL considers a generic plan from the sixth run of a prepared statement
		flushWithOutcomes(store, []secWriteEntry{{agentID: agent, e: event}})
	}
	if n := store.ingestionCounter(agent).failed.Load(); n != 0 {
		t.Fatalf("%d updates failed beside a compressed chunk", n)
	}
	// A named statement would turn to a generic plan on a large table, which decompresses every chunk.
	var named int
	if err := strict.QueryRow(ctx, `SELECT count(*) FROM pg_prepared_statements WHERE statement LIKE 'SELECT v.n%' OR statement LIKE 'UPDATE host_security_events%'`).Scan(&named); err != nil || named != 0 {
		t.Fatalf("%d prepared outcome statements: %v", named, err)
	}
}
