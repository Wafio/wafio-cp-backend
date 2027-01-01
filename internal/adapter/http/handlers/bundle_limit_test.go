package handlers

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/engine"
)

// slowSizer counts the builds and how many run at once.
type slowSizer struct {
	mu        sync.Mutex
	now, most int
	built     map[string]int
	takes     time.Duration
}

func (s *slowSizer) BundleBytes(_ context.Context, _, agentID string, _ func([]repository.WAFBundleAppRow) []repository.WAFBundleAppRow) (int, error) {
	s.mu.Lock()
	s.now++
	s.most = max(s.most, s.now)
	s.built[agentID]++
	s.mu.Unlock()
	time.Sleep(s.takes)
	s.mu.Lock()
	s.now--
	s.mu.Unlock()
	return engine.MaxAgentBundleBytes + 1, nil
}

func (s *slowSizer) builds() (total, most, ofOne int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range s.built {
		total += n
		ofOne = max(ofOne, n)
	}
	return total, s.most, ofOne
}

func wafAgents(ids ...string) []repository.AgentWithHostInfo {
	out := make([]repository.AgentWithHostInfo, len(ids))
	for i, id := range ids {
		out[i].ID, out[i].ProjectID, out[i].Kind = id, "p", domain.AgentKindWAF
	}
	return out
}

func TestFleetAnswersBuildOneBundleAtATime(t *testing.T) {
	sizer := &slowSizer{built: map[string]int{}, takes: 100 * time.Millisecond}
	h := &AgentManagerHandler{Bundles: sizer}
	ids := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q", "r", "s", "t"}
	start := time.Now()
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() { h.markOverLimit(context.Background(), wafAgents(ids...)) })
	}
	wg.Wait()
	if took := time.Since(start); took > time.Second {
		t.Errorf("answers waited %s for the builds of %d agents", took, len(ids))
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if total, _, _ := sizer.builds(); total >= len(ids) {
			break
		}
	}
	time.Sleep(2 * sizer.takes)
	if total, most, ofOne := sizer.builds(); total != len(ids) || most != 1 || ofOne != 1 {
		t.Errorf("%d builds, %d at once, %d of one agent; want %d, 1, 1", total, most, ofOne, len(ids))
	}
	out := wafAgents(ids...)
	h.markOverLimit(context.Background(), out)
	for _, a := range out {
		if a.BundleOverLimit == nil {
			t.Fatalf("agent %s is not marked after its size is known", a.ID)
		}
	}
}

// sentSizer also knows what was last built for a connected agent.
type sentSizer struct{ *slowSizer }

func (sentSizer) KnownBundleSize(string) (int, time.Time, bool) {
	return engine.MaxAgentBundleBytes + 7, time.Now(), true
}

func TestFleetAnswersUseTheSizeThatWasSent(t *testing.T) {
	sizer := &slowSizer{built: map[string]int{}}
	h := &AgentManagerHandler{Bundles: sentSizer{sizer}}
	out := wafAgents("a")
	h.markOverLimit(context.Background(), out)
	if total, _, _ := sizer.builds(); total != 0 || out[0].BundleOverLimit == nil || out[0].BundleOverLimit.Size != engine.MaxAgentBundleBytes+7 {
		t.Errorf("builds %d, mark %+v", total, out[0].BundleOverLimit)
	}
}
