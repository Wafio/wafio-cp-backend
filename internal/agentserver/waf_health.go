package agentserver

import (
	"context"
	"log"
	"math"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// wafHealthWriter is the slice of the repository that stores heartbeat
// health counters. Narrow so ingestion can be tested without a database.
type wafHealthWriter interface {
	UpdateAgentWAFHealth(ctx context.Context, projectID, agentID string, h repository.AgentWAFHealth) error
	UpdateAgentFeatures(ctx context.Context, projectID, agentID string, scriptRules, maintenance, tlsCertificates, eachValue, longText *bool, hostBound bool) error
}

// wafHealthFromHeartbeat extracts the inspection-health fields (5-8, 11-20)
// from a heartbeat. ok is false when the agent reported none of them (pre-v1.2
// WAF agent, or a host/eBPF agent), so stored values are left untouched.
func wafHealthFromHeartbeat(hb *agentv1.Heartbeat) (h repository.AgentWAFHealth, ok bool) {
	if hb == nil {
		return h, false
	}
	h = repository.AgentWAFHealth{
		AnalyzePanicsTotal:        clampCounter(hb.AnalyzePanicsTotal),
		EnginePanicsTotal:         clampCounter(hb.EnginePanicsTotal),
		PartialCoverageTotal:      clampCounter(hb.PartialCoverageTotal),
		ParseBudgetExhaustedTotal: clampCounter(hb.ParseBudgetExhaustedTotal),
		// Fields 11-19.
		ScriptIncompleteTotal:    clampCounter(hb.ScriptIncompleteTotal),
		ScriptErrorsTotal:        clampCounter(hb.ScriptErrorsTotal),
		ScriptRulesRejectedTotal: clampCounter(hb.ScriptRulesRejectedTotal),
		ScriptRunsInFlight:       nonNegative(hb.ScriptRunsInFlight),
		AgentPanicsTotal:         clampCounter(hb.AgentPanicsTotal),
		AnalyzeLatencyP50Us:      clampCounter(hb.AnalyzeLatencyP50Us),
		AnalyzeLatencyP95Us:      clampCounter(hb.AnalyzeLatencyP95Us),
		AnalyzeLatencyP99Us:      clampCounter(hb.AnalyzeLatencyP99Us),
		AnalyzeLatencySamples:    clampCounter(hb.AnalyzeLatencySamples),
		// Field 20.
		RegexRulesDroppedTotal: clampCounter(hb.RegexRulesDroppedTotal),
		// Fields 9-10.
		BundleSource:     bundleSource(hb.BundleSource),
		BundleGeneration: nonNegative(hb.BundleGeneration),
	}
	return h, h.Reported()
}

// bundleSource keeps a heartbeat's bundle_source to the values the agent
// defines; anything else (a newer agent, a garbled value) is stored as
// "unknown" so the column never holds agent-chosen text. nil stays nil.
func bundleSource(v *string) *string {
	if v == nil {
		return nil
	}
	s := *v
	switch s {
	case "", "live", "cache", "cache_stale":
	default:
		s = "unknown"
	}
	return &s
}

// nonNegative copies an optional gauge, clamping a negative value to 0.
func nonNegative(v *int64) *int64 {
	if v == nil {
		return nil
	}
	n := max(*v, 0)
	return &n
}

// clampCounter converts an optional uint64 counter to the BIGINT column type,
// saturating at MaxInt64. nil stays nil (not reported).
func clampCounter(v *uint64) *int64 {
	if v == nil {
		return nil
	}
	n := int64(math.MaxInt64)
	if *v < math.MaxInt64 {
		n = int64(*v)
	}
	return &n
}

// healthWriter returns the store for heartbeat counters: the test seam when
// set, otherwise the agents repository. nil when neither is available.
func (s *Server) healthWriter() wafHealthWriter {
	if s.wafHealth != nil {
		return s.wafHealth
	}
	if s.Repo != nil && s.Repo.EBPF != nil {
		return s.Repo.EBPF
	}
	return nil
}

// storeWAFHealth persists the heartbeat's inspection-health counters on the
// agent row. Synchronous; the heartbeat goroutine of the stream calls it.
func (s *Server) storeWAFHealth(projectID, agentName string, hb *agentv1.Heartbeat) {
	defer recoverPanic("store-waf-health") // runs on the heartbeat goroutine
	h, ok := wafHealthFromHeartbeat(hb)
	if !ok {
		return
	}
	w := s.healthWriter()
	if w == nil {
		return
	}
	agentID := s.resolveAgentID(projectID, agentName)
	if agentID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := w.UpdateAgentWAFHealth(ctx, projectID, agentID, h); err != nil {
		log.Printf("[agentserver] store waf health failed project=%s agent=%s: %v", projectID, agentID, err)
	}
}
