package agentserver

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A push requested while one for the same agent runs is coalesced into one
// more push, never run concurrently.
func TestTracePushCoalescesPerAgent(t *testing.T) {
	s := &Server{}
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	var calls, inFlight, maxInFlight atomic.Int32
	s.tracePush.pushFn = func(agentID, projectID string) bool {
		n := inFlight.Add(1)
		if n > maxInFlight.Load() {
			maxInFlight.Store(n)
		}
		calls.Add(1)
		started <- struct{}{}
		<-release
		inFlight.Add(-1)
		return true
	}
	done := make(chan struct{})
	go func() { s.PushTracePoliciesViaGRPC("a1", "p1"); close(done) }()
	<-started
	for range 5 {
		s.PushTracePoliciesViaGRPC("a1", "p1") // returns at once: coalesced
	}
	close(release)
	<-done
	if got := calls.Load(); got != 2 {
		t.Fatalf("pushes = %d, want 2 (first + one coalesced)", got)
	}
	if maxInFlight.Load() != 1 {
		t.Fatalf("pushes of one agent overlapped")
	}
	s.tracePush.mu.Lock()
	defer s.tracePush.mu.Unlock()
	if len(s.tracePush.agents) != 0 || len(s.tracePush.projects) != 0 {
		t.Fatalf("scheduler state not released: %d agents, %d projects", len(s.tracePush.agents), len(s.tracePush.projects))
	}
}

// One project's pushes are bounded and never hold back another project's.
func TestTracePushBoundedPerProject(t *testing.T) {
	old := tracePushPerProject
	tracePushPerProject = 2
	t.Cleanup(func() { tracePushPerProject = old })
	s := &Server{}
	release := make(chan struct{})
	var mu sync.Mutex
	inFlight := map[string]int{}
	maxBusy := 0
	otherDone := make(chan struct{})
	s.tracePush.pushFn = func(agentID, projectID string) bool {
		if projectID == "other" {
			close(otherDone)
			return true
		}
		mu.Lock()
		inFlight[projectID]++
		maxBusy = max(maxBusy, inFlight[projectID])
		mu.Unlock()
		<-release
		mu.Lock()
		inFlight[projectID]--
		mu.Unlock()
		return true
	}
	var wg sync.WaitGroup
	for _, a := range []string{"a1", "a2", "a3", "a4", "a5"} {
		wg.Add(1)
		go func() { defer wg.Done(); s.PushTracePoliciesViaGRPC(a, "busy") }()
	}
	time.Sleep(50 * time.Millisecond)
	go s.PushTracePoliciesViaGRPC("b1", "other")
	select {
	case <-otherDone:
	case <-time.After(2 * time.Second):
		t.Fatal("another project's push waited on a busy project")
	}
	close(release)
	wg.Wait()
	if maxBusy != 2 {
		t.Fatalf("max concurrent pushes of one project = %d, want 2", maxBusy)
	}
}

// A push that could not read the rows is tried again, a bounded number of times.
func TestTracePushRetriesAFailedRead(t *testing.T) {
	old := tracePushRetryDelay
	tracePushRetryDelay = time.Millisecond
	t.Cleanup(func() { tracePushRetryDelay = old })
	for failures, want := range map[int]int{2: 3, 100: 1 + tracePushRetries} {
		s := &Server{}
		calls := 0
		s.tracePush.pushFn = func(string, string) bool { calls++; return calls > failures }
		s.PushTracePoliciesViaGRPC("a1", "p1")
// A takeover starts a restore loop on a stream whose earlier one still waits: only one stays.
func TestOneTracePolicyRestoreLoopPerStream(t *testing.T) {
	s := &Server{streams: map[string]*streamHandle{}, traceRestoreDelay: time.Millisecond}
	s.tracePush.pushFn = func(string, string) bool { return true }
	h := &streamHandle{agentKind: "host", projectID: "p1", ebpfAgentID: "a1"}
	s.registerStream(h)
	var loops atomic.Int32
	for range 20 {
		loops.Add(1)
		go func() {
			defer loops.Add(-1)
			s.restoreTracePolicies(h)
		}()
	}
	waitUntil(t, "one loop", func() bool { return loops.Load() == 1 })
	s.unregisterStream(h)
	waitUntil(t, "no loop", func() bool { return loops.Load() == 0 })
}

		if calls != want {
			t.Errorf("%d failed reads: %d pushes, want %d", failures, calls, want)
		}
	}
}

func TestNextTracePushGenerationIncreases(t *testing.T) {
	s := &Server{}
	prev := int64(0)
	for range 1000 {
		g := s.nextTracePushGeneration()
		if g <= prev {
			t.Fatalf("generation %d not above %d", g, prev)
		}
		prev = g
	}
}
