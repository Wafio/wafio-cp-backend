package repository

import (
	"context"
	"testing"
	"time"
)

func TestExpiredHostRowsAreNotQueued(t *testing.T) {
	var events, entries int
	store := newHostEventStore(nil, func(b []secWriteEntry) { events += len(b) }, func(b []enfWriteEntry) { entries += len(b) })
	store.secKeepDays.Store(7)
	store.enfKeepDays.Store(30)
	ago := func(days int) time.Time { return time.Now().AddDate(0, 0, -days) }
	var trace []TraceEventRow
	for _, at := range []time.Time{ago(9), ago(7), {}} {
		trace = append(trace, TraceEventRow{EventTime: at, SeverityName: "critical"})
	}
	if err := store.InsertSecurityEvents("a", trace); err != nil {
		t.Fatal(err)
	}
	if err := store.InsertEnforcementEntries("a", []EnforcementLogRow{{EventTime: ago(32)}, {EventTime: ago(30)}, {}}); err != nil {
		t.Fatal(err)
	}
	store.Close()
	if c := store.ingestionCounter("a"); events != 2 || entries != 2 || c.rejected.Load() != 2 || c.accepted.Load() != 4 {
		t.Fatalf("written %d events and %d entries, rejected %d, accepted %d; want 2, 2, 2, 4",
			events, entries, c.rejected.Load(), c.accepted.Load())
	}
}

func TestDBRetentionReadFromSettingAndPolicy(t *testing.T) {
	pool, _, _ := hostRowsDB(t)
	ctx := context.Background()
	var before []byte
	_ = pool.QueryRow(ctx, `SELECT value FROM system_settings WHERE key = 'data_retention'`).Scan(&before)
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM system_settings WHERE key = 'data_retention'`)
		if before != nil {
			_, _ = pool.Exec(ctx, `INSERT INTO system_settings (key, value) VALUES ('data_retention', $1)`, before)
		}
	})
	if _, err := pool.Exec(ctx, `INSERT INTO system_settings (key, value) VALUES ('data_retention', '{"tables":{"host_security_events":40,"host_enforcement_events":7}}')
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`); err != nil {
		t.Fatal(err)
	}
	store := newHostEventStore(pool, nil, nil)
	defer store.Close()
	store.readRetention()
	// The saved 40 days win over the default 7; a saved 7 does not shorten the default 30.
	if sec, enf := store.secKeepDays.Load(), store.enfKeepDays.Load(); sec != 40 || enf != 30 {
		t.Fatalf("keep days %d and %d, want 40 and 30", sec, enf)
	}
}

// An event dated far ahead is stored under its receive time; its outcome still finds it.
func TestDBOutcomeOfAnEventDatedAhead(t *testing.T) {
	pool, agent, _ := hostRowsDB(t)
	store := newHostEventStore(pool, nil, nil)
	defer store.Close()
	stored := TraceEventRow{EventTime: time.Now(), EventID: "ahead-1", SeverityName: "critical"}
	update := stored
	update.EventTime, update.OutcomeUpdate, update.SignalOutcome = time.Now().Add(48*time.Hour), true, "accepted"
	store.flushSecurityBatch([]secWriteEntry{{agentID: agent, e: stored}, {agentID: agent, e: update}})
	store.Close() // the outcome writer finishes its queue

	var outcome string
	if err := pool.QueryRow(context.Background(), `SELECT signal_outcome FROM host_security_events WHERE agent_id=$1`, agent).Scan(&outcome); err != nil || outcome != "accepted" {
		t.Fatalf("outcome %q, %v", outcome, err)
	}
}
