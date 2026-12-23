package repository

import (
	"errors"
	"testing"
	"time"
)

// A tenant that floods the queue fills its own share only: the next agent of the account and the next
// account are still admitted, and an agent alone holds what the whole queue used to.
func TestHostQueueIsSharedByTenants(t *testing.T) {
	s := &HostEventStore{secCh: make(chan secWriteEntry, hostQueueRows), stop: make(chan struct{})}
	s.ownerOf = func(agentID string) string { return agentID[:1] }
	insert := func(agent string, rows int) error {
		events := make([]TraceEventRow, rows)
		for i := range events {
			events[i].SeverityName = "critical"
		}
		return s.InsertSecurityEvents(agent, events)
	}
	for range 4096 / 256 {
		if err := insert("a1", 256); err != nil {
			t.Fatal(err)
		}
	}
	if err := insert("a1", 1); !errors.Is(err, ErrTelemetryQueueFull) {
		t.Fatalf("flooding agent: %v, want queue full", err)
	}
	// A batch that sampling leaves nothing of is no queue row.
	s.secKeepDays.Store(1)
	if err := s.InsertSecurityEvents("a1", []TraceEventRow{{SeverityName: "critical", EventTime: time.Now().Add(-72 * time.Hour)}}); err != nil {
		t.Fatalf("batch with nothing to queue: %v", err)
	}
	for agent, rows := range map[string]int{"a2": 1000, "b1": 1000} {
		if err := insert(agent, rows); err != nil {
			t.Fatalf("%s beside a flood: %v", agent, err)
		}
	}
	// More agents of the flooding account still leave room for the others.
	for _, agent := range []string{"a3", "a4", "a5", "a6"} {
		for insert(agent, 100) == nil {
		}
	}
	if held := s.secShare.held.OwnerCount("a"); held > hostQueueRows/2 {
		t.Fatalf("one account holds %d rows", held)
	}
	if err := insert("c1", 1000); err != nil {
		t.Fatalf("another account: %v", err)
	}
	for range len(s.secCh) {
		entry := <-s.secCh
		s.secShare.release(entry.agentID)
	}
	if held, err := s.secShare.held.Total(), insert("a1", 4096); held != 0 || err != nil {
		t.Fatalf("%d rows still charged after the queue drained; then %v", held, err)
	}
}
