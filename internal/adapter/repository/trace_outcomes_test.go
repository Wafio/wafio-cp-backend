package repository

import (
	"context"
	"fmt"
	"github.com/google/uuid"
	"testing"
	"time"
)

func TestTraceOutcomesSurviveColdQueriesExactly(t *testing.T) {
	_, pool, project := incidentTestSetup(t)
	defer pool.Close()
	ctx := t.Context()
	var user string
	if err := pool.QueryRow(ctx, `SELECT user_id FROM projects WHERE id=$1`, project).Scan(&user); err != nil {
		t.Fatal(err)
	}
	agent := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO agents(id,user_id,project_id,name,kind) VALUES($1,$2,$3,$4,'host')`, agent, user, project, agent); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM host_security_events WHERE agent_id=$1`, agent)
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id=$1`, agent)
	}()
	store := &HostEventStore{pool: pool}
	signalErr := int32(-3)
	flushWithOutcomes(store, []secWriteEntry{{agentID: agent, e: TraceEventRow{PID: 3, EventTime: time.Now(), Category: "process", SeverityName: "critical", ProcessStartNS: "18446744073709551615", SignalOutcome: "failed", SignalError: &signalErr, ActivityOutcome: "attempt"}}})
	checks := []func() ([]TraceEventRow, error){func() ([]TraceEventRow, error) { return store.QuerySecurityEvents(ctx, agent, 10) }, func() ([]TraceEventRow, error) { return store.QuerySecurityEventsByCategory(ctx, agent, "process", 10) }, func() ([]TraceEventRow, error) {
		return store.QuerySecurityEventsSince(ctx, agent, time.Now().Add(-time.Minute), 10, 0)
	}, func() ([]TraceEventRow, error) { return store.QuerySecurityEventsMulti(ctx, []string{agent}, 0, 10) }}
	for _, query := range checks {
		rows, err := query()
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 {
			t.Fatalf("lost cold row %d", len(rows))
		}
		got := rows[0]
		if got.ProcessStartNS != "18446744073709551615" || got.SignalOutcome != "failed" || got.SignalError == nil || *got.SignalError != -3 || got.ActivityOutcome != "attempt" {
			t.Fatalf("lost exact outcome %+v", got)
		}
	}
	original, err := store.QuerySecurityEvents(ctx, agent, 10)
	if err != nil {
		t.Fatal(err)
	}
	update := original[0]
	update.OutcomeUpdate = true
	update.SignalOutcome = "accepted"
	update.SignalError = nil
	flushWithOutcomes(store, []secWriteEntry{{agentID: agent, e: update}})
	updated, err := store.QuerySecurityEvents(ctx, agent, 10)
	if err != nil || len(updated) != 1 || updated[0].SignalOutcome != "accepted" {
		t.Fatalf("outcome update duplicated/lost original %+v %v", updated, err)
	}
	flushWithOutcomes(store, []secWriteEntry{{agentID: agent, e: TraceEventRow{PID: 4, EventTime: time.Now(), Category: "process"}}})
	rows, err := store.QuerySecurityEvents(ctx, agent, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.PID == 4 && (row.SignalOutcome != "unknown" || row.ActivityOutcome != "unknown" || row.SignalError != nil) {
			t.Fatal("missing outcome became success")
		}
	}
}

func TestStableTraceIdentitySeparatesSameMicrosecondOutcomes(t *testing.T) {
	_, pool, project := incidentTestSetup(t)
	defer pool.Close()
	ctx := t.Context()
	var user string
	if err := pool.QueryRow(ctx, `SELECT user_id FROM projects WHERE id=$1`, project).Scan(&user); err != nil {
		t.Fatal(err)
	}
	agent := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO agents(id,user_id,project_id,name,kind) VALUES($1,$2,$3,$4,'host')`, agent, user, project, agent); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM host_security_events WHERE agent_id=$1`, agent)
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id=$1`, agent)
	}()
	at := time.Now().Truncate(time.Microsecond)
	first := TraceEventRow{EventID: "boot:100:42:1", EventTime: at.Add(100 * time.Nanosecond), PID: 42, TID: 42, EventType: 1, ProcessStartNS: "12345678901234567890", Category: "process", SignalOutcome: "requested", ActivityOutcome: "attempt"}
	second := first
	second.EventID = "boot:200:42:1"
	second.EventTime = at.Add(200 * time.Nanosecond)
	store := &HostEventStore{pool: pool}
	flushWithOutcomes(store, []secWriteEntry{{agentID: agent, e: first}, {agentID: agent, e: second}})
	update := second
	update.OutcomeUpdate = true
	update.SignalOutcome = "accepted"
	flushWithOutcomes(store, []secWriteEntry{{agentID: agent, e: update}})
	rows, err := store.QuerySecurityEvents(ctx, agent, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || !rows[0].EventTime.Equal(rows[1].EventTime) {
		t.Fatalf("fixture must share DB microsecond: %+v", rows)
	}
	outcomes := map[string]string{}
	for _, row := range rows {
		outcomes[row.EventID] = row.SignalOutcome
	}
	if outcomes[first.EventID] != "requested" || outcomes[second.EventID] != "accepted" {
		t.Fatalf("cross-event outcome corruption: %+v", outcomes)
	}
	// A modern update with an unknown ID must never fall back to the lossy timestamp key.
	update.EventID = "boot:unknown:42:1"
	update.SignalOutcome = "failed"
	flushWithOutcomes(store, []secWriteEntry{{agentID: agent, e: update}})
	rows, err = store.QuerySecurityEvents(ctx, agent, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if outcomes[row.EventID] != row.SignalOutcome {
			t.Fatal("unknown event ID fell back to timestamp")
		}
	}
	cache := newTraceEventCache()
	cache.push(liveTenant{}, agent, []TraceEventRow{first, second})
	update = second
	update.OutcomeUpdate = true
	update.EventTime = at
	update.SignalOutcome = "accepted"
	cache.push(liveTenant{}, agent, []TraceEventRow{update})
	live, ok := cache.recent(agent, 10)
	if !ok || len(live) != 2 {
		t.Fatal("live update created an extra event")
	}
	for _, row := range live {
		if outcomes[row.EventID] != row.SignalOutcome {
			t.Fatalf("live identity mismatch %+v", row)
		}
	}
}

// flushWithOutcomes writes a batch and then its outcome updates, as the two writers do, on a store
// that runs no outcome writer.
// The program path and whether it was confirmed come back from every event query; an event without a
// path has neither column set.
func TestDBTraceEventProgramPath(t *testing.T) {
	pool, agent, _ := hostRowsDB(t)
	ctx := context.Background()
	store := &HostEventStore{pool: pool}
	now := time.Now()
	row := func(pid int, path string, onHost bool) secWriteEntry {
		return secWriteEntry{agentID: agent, e: TraceEventRow{PID: pid, EventTime: now.Add(time.Duration(pid) * time.Millisecond),
			Category: "process", Severity: 3, SeverityName: "high", ExePath: path, ExeOnHost: onHost}}
	}
	flushWithOutcomes(store, []secWriteEntry{row(1, "/opt/a/agent", true), row(2, "/opt/b\x00/agent", false), row(3, "", false)})
	want := map[int]string{1: "/opt/a/agent true", 2: "/opt/b\uFFFD/agent false", 3: " false"}
	for name, query := range map[string]func() ([]TraceEventRow, error){
		"recent":   func() ([]TraceEventRow, error) { return store.QuerySecurityEvents(ctx, agent, 10) },
		"category": func() ([]TraceEventRow, error) { return store.QuerySecurityEventsByCategory(ctx, agent, "process", 10) },
		"since": func() ([]TraceEventRow, error) {
			return store.QuerySecurityEventsSince(ctx, agent, now.Add(-time.Minute), 10, 0)
		},
		"many agents": func() ([]TraceEventRow, error) { return store.QuerySecurityEventsMulti(ctx, []string{agent}, 0, 10) },
	} {
		rows, err := query()
		if err != nil || len(rows) != 3 {
			t.Fatalf("%s: %d rows, %v", name, len(rows), err)
		}
		for _, got := range rows {
			if have := fmt.Sprintf("%s %v", got.ExePath, got.ExeOnHost); have != want[got.PID] {
				t.Errorf("%s: pid %d has %q, want %q", name, got.PID, have, want[got.PID])
			}
		}
	}
	var empty int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM host_security_events WHERE agent_id=$1 AND exe_path IS NULL AND exe_on_host IS NULL`, agent).Scan(&empty); err != nil || empty != 1 {
		t.Fatalf("%d rows with neither column set (%v), want 1", empty, err)
	}
}

func flushWithOutcomes(s *HostEventStore, batch []secWriteEntry) {
	s.outCh = make(chan secWriteEntry, 3*len(batch))
	s.flushSecurityBatch(batch)
	close(s.outCh)
	s.runOutcomeWriter()
}
