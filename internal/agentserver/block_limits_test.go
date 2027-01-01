package agentserver

import (
	"fmt"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/engine"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// One agent's block window is capped; past the cap the oldest entry
// goes and the eviction is counted.
func TestBlockWindowCappedPerAgent(t *testing.T) {
	s := NewBlockWindowStore()
	s.perAgentCap = 3
	for i := 0; i < 5; i++ {
		s.Record(entry("", "p1", "a1", fmt.Sprintf("203.0.113.%d", i), time.Hour))
	}
	got := s.ListActive("p1", "a1")
	if len(got) != 3 {
		t.Fatalf("%d active entries, want the cap of 3", len(got))
	}
	if got[0].Key != "203.0.113.2" {
		t.Fatalf("oldest kept entry %q; the two oldest should have been evicted", got[0].Key)
	}
	if s.Evicted() != 2 {
		t.Fatalf("evicted = %d, want 2", s.Evicted())
	}
	// Another agent is not affected by a1's cap.
	s.Record(entry("", "p1", "a2", "198.51.100.1", time.Hour))
	if len(s.ListActive("p1", "a2")) != 1 {
		t.Fatal("a2 lost its entry to a1's cap")
	}
}

// Entry IDs are random and a colliding ID never overwrites another
// project's entry; ListActive never returns another tenant's entry.
func TestBlockWindowIDsNeverCollideAcrossProjects(t *testing.T) {
	s := NewBlockWindowStore()
	s.Record(entry("same-id", "p1", "a1", "203.0.113.1", time.Hour))
	s.Record(entry("same-id", "p2", "a1", "203.0.113.9", time.Hour))
	p1, p2 := s.ListActive("p1", "a1"), s.ListActive("p2", "a1")
	if len(p1) != 1 || len(p2) != 1 {
		t.Fatalf("p1=%d p2=%d entries, want 1 each", len(p1), len(p2))
	}
	if p1[0].Key != "203.0.113.1" || p2[0].Key != "203.0.113.9" {
		t.Fatalf("entries crossed projects: p1=%q p2=%q", p1[0].Key, p2[0].Key)
	}
	if a, b := newBlockEntryID(), newBlockEntryID(); a == b || len(a) != 32 {
		t.Fatalf("IDs %q %q: want distinct 128-bit hex", a, b)
	}
}

// Block work never blocks the receive loop and never fans out an
// unbounded number of goroutines: past the queue it is dropped and counted.
func TestEnqueueBlockDropsWhenFull(t *testing.T) {
	s := &Server{}
	// Fill the queue without workers draining it.
	s.blocks.once.Do(func() { s.blocks.jobs = newFairQueue[blockJob](2) })
	dec := &agentv1.WAFDecisionEvent{Action: "block", Categories: []string{"sqli"}}
	for i := 0; i < 5; i++ {
		s.enqueueBlock("p1", "agent", dec)
	}
	if got := s.BlockQueueDropped(); got != 3 {
		t.Fatalf("dropped = %d, want 3", got)
	}
}

// A project flooding block decisions fills the shared queue only up
// to the point where another project needs room; the other project's block
// still gets in and the flooder's newest job is the one dropped.
func TestEnqueueBlockFloodStaysInFloodingProject(t *testing.T) {
	s := &Server{}
	s.blocks.once.Do(func() { s.blocks.jobs = newFairQueue[blockJob](8) })
	dec := &agentv1.WAFDecisionEvent{Action: "block", Categories: []string{"sqli"}}
	for i := 0; i < 1000; i++ {
		s.enqueueBlock("flood", "agent", dec)
	}
	for i := 0; i < 3; i++ {
		s.enqueueBlock("victim", "agent", dec)
	}
	if got := s.blocks.jobs.tenantLen("victim"); got != 3 {
		t.Fatalf("victim holds %d jobs, want 3", got)
	}
	if got := s.blocks.jobs.tenantLen("flood"); got != 5 {
		t.Fatalf("flood holds %d jobs, want 5", got)
	}
	if got := s.BlockQueueDropped(); got != 995 {
		t.Fatalf("dropped = %d, want 995 (all charged to the flooder)", got)
	}
}

// The lockout rules are read once per (project, app) per TTL, not per
// block decision.
func TestLockoutCacheTTL(t *testing.T) {
	var c lockoutCache
	now := time.Now()
	if _, ok := c.get("p|a", now); ok {
		t.Fatal("empty cache hit")
	}
	c.put("p|a", lockoutRules{exceptions: []engine.PathExceptionConfig{{}}}, now)
	if rules, ok := c.get("p|a", now.Add(lockoutCacheTTL/2)); !ok || len(rules.exceptions) != 1 {
		t.Fatal("fresh entry missed")
	}
	if _, ok := c.get("p|a", now.Add(lockoutCacheTTL)); ok {
		t.Fatal("expired entry served")
	}
}

// What the block policy says about the time and the host firewall reaches the rules an active block is made from.
func TestLockoutRulesOfABlockPolicy(t *testing.T) {
	for target, inKernel := range map[string]bool{"kernel": true, "waf": false} {
		rules := parseLockoutRules([]byte(`{"block_policy":{"enabled":true,"block_after_n_blocks":5,"block_duration_sec":600,"target":"` + target + `"}}`))
		if rules.blockFor != 10*time.Minute || rules.blockInKernel != inKernel {
			t.Errorf("target %s: %+v", target, rules)
		}
	}
	for doc, want := range map[string]bool{"": true, " {} ": true, "[]": true, "null": true, `{"challenge":{}}`: false} {
		if replacesNothing([]byte(doc)) != want {
			t.Errorf("rules %q replace nothing: %t, want %t", doc, !want, want)
		}
	}
}

// Only a refusal that lasts is an active block: the block of the block policy, for the time the app sets, and a
// lockout of the login protection. Any other refused request says nothing about the next one.
func TestOnlyLastingRefusalsAreActiveBlocks(t *testing.T) {
	s := &Server{
		Repo:         &repository.Repository{EBPF: &repository.EBPFRepo{}},
		BlockWindow:  NewBlockWindowStore(),
		agentIDCache: map[string]string{"p1|waf": "a1"},
	}
	s.lockouts.put("p1|app", lockoutRules{blockFor: 10 * time.Minute}, time.Now())
	refuse := func(category string) {
		s.recordBlockWindowEntry("p1", "waf", &agentv1.WAFDecisionEvent{
			Action: "block", AppId: "app", RemoteIp: "203.0.113.7", Uri: "/upload", Categories: []string{category},
		}, "/upload")
	}
	for _, category := range []string{"BodyLimit", "body_limit", "SQLi", "Geo"} {
		refuse(category)
	}
	if got := s.BlockWindow.ListActive("p1", "a1"); len(got) != 0 {
		t.Fatalf("active blocks %+v, want none", got)
	}
	refuse("Policy")
	got := s.BlockWindow.ListActive("p1", "a1")
	if len(got) != 1 || got[0].Reason != "BlockPolicy" || got[0].UnblockType != "blockpolicy" || got[0].UnblockKey != "203.0.113.7" {
		t.Fatalf("active blocks %+v, want the one of the block policy", got)
	}
	if left := time.Until(got[0].ExpiresAt); left > 10*time.Minute || left < 9*time.Minute {
		t.Errorf("it ends in %s, want the 10 minutes of the app", left)
	}
	ends := got[0].ExpiresAt
	refuse("Policy")
	if got := s.BlockWindow.ListActive("p1", "a1"); len(got) != 1 || !got[0].ExpiresAt.Equal(ends) {
		t.Errorf("a further request moved the end: %+v, was %s", got, ends)
	}
	began := got[0].BlockedAt
	s.recordBlockWindowEntry("p1", "waf", &agentv1.WAFDecisionEvent{
		Action: "block", AppId: "app", RemoteIp: "203.0.113.7", Uri: "/other", Categories: []string{"Policy"},
	}, "/other")
	if got := s.BlockWindow.ListActive("p1", "a1"); len(got) != 1 || !got[0].ExpiresAt.Equal(ends) || !got[0].BlockedAt.Equal(began) {
		t.Errorf("a request for another path made another block: %+v", got)
	}
	refuse("LoginProtection")
	if got := s.BlockWindow.ListActive("p1", "a1"); len(got) != 2 {
		t.Errorf("active blocks %+v, want the lockout as well", got)
	}
}
