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
	s := &Server{tracePushPerProject: 2}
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

// connectedHost registers a host agent's stream: a push that failed is tried again only while one
// is there.
func connectedHost(s *Server) *streamHandle {
	s.streams = map[string]*streamHandle{}
	h := &streamHandle{agentKind: "host", projectID: "p1", ebpfAgentID: "a1"}
	s.registerStream(h)
	return h
}

// A push that could not read the rows is tried again for as long as the agent is connected.
func TestTracePushRetriesWhileTheAgentIsConnected(t *testing.T) {
	s := &Server{tracePushRetryDelay: time.Microsecond}
	connectedHost(s)
	calls := 0
	s.tracePush.pushFn = func(string, string) bool { calls++; return calls > 100 }
	s.PushTracePoliciesViaGRPC("a1", "p1")
	if calls != 101 {
		t.Errorf("%d pushes, want 101: 100 failed reads and the one that loads", calls)
	}
}

// A newer push and the end of the agent's stream both end the pause before a retry.
func TestTracePushPauseEndsEarly(t *testing.T) {
	for name, tc := range map[string]struct {
		act   func(*Server, *streamHandle)
		calls int32
	}{
		// The failed push, the retry, and the one more the newer request asks for.
		"newer push":   {func(s *Server, _ *streamHandle) { s.PushTracePoliciesViaGRPC("a1", "p1") }, 3},
		"stream ended": {func(s *Server, h *streamHandle) { s.unregisterStream(h) }, 1},
	} {
		s := &Server{tracePushRetryDelay: time.Hour}
		h := connectedHost(s)
		var calls atomic.Int32
		s.tracePush.pushFn = func(string, string) bool { return calls.Add(1) > 1 }
		done := make(chan struct{})
		go func() { s.PushTracePoliciesViaGRPC("a1", "p1"); close(done) }()
		waitUntil(t, "a failed push", func() bool { return calls.Load() == 1 })
		tc.act(s, h)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: the pause went on", name)
		}
		if got := calls.Load(); got != tc.calls {
			t.Errorf("%s: %d pushes, want %d", name, got, tc.calls)
		}
	}
}

// The pause doubles up to a minute, and agents that failed together do not wait alike.
func TestTracePushRetryPause(t *testing.T) {
	for failed, full := range map[int]time.Duration{1: 2 * time.Second, 2: 4 * time.Second, 5: 32 * time.Second, 6: time.Minute, 1000: time.Minute} {
		seen := map[time.Duration]bool{}
		for range 100 {
			got := tracePushRetryPause(2*time.Second, failed)
			if got < full/2 || got > full {
				t.Fatalf("after %d failures: %s, want between %s and %s", failed, got, full/2, full)
			}
			seen[got] = true
		}
		if len(seen) == 1 {
			t.Errorf("after %d failures: every agent waits the same", failed)
		}
	}
}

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
