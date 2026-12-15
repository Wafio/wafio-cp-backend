package tracefilter

// Temporal event correlation engine.
//
// The per-event detection rules are stateless: a real intrusion unfolds as a
// CHAIN of individually-low-severity events (drop payload, make executable,
// execute from web root, call out). This engine correlates trace events per
// entity (process or cgroup) inside sliding time windows. The control plane
// runs it at ingest and escalates the event that completes a chain to
// CRITICAL; a host agent runs it on its own event stream for the chains whose
// action is kill, so it can stop the chain on the host (Step).

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// Entity scopes for correlation rules.
const (
	CorrelateByProcess = "process" // PID + process start time (reuse-safe)
	CorrelateByCgroup  = "cgroup"  // container/pod scoped
)

// Actions of a correlation rule. Every completed chain escalates its event at
// ingest; kill also has host agents stop it where it runs.
const (
	CorrelationActionEscalate = "escalate"
	CorrelationActionKill     = "kill"
)

// Kills reports whether the rule's action is kill.
func (r *CorrelationRule) Kills() bool { return r.Action == CorrelationActionKill }

type chainProgress struct {
	stage  int // -1 = completed, cooling down until coolUntil
	lastAt time.Time
	// coolUntil: after a completion the entity cannot start the chain again
	// before this time, so one compromise escalates one event per MaxSpan
	// instead of every later read+connect pair of the same process.
	coolUntil time.Time
}

// CorrelationStep is what one event did to one rule's chain: it reached Stage
// (0-based), and Completed when that is the last stage.
type CorrelationStep struct {
	Rule      *CorrelationRule
	Stage     int
	Completed bool
}

// CorrelationEngine evaluates events against multi-stage rules. Safe for
// concurrent use; state is bounded (maxEntities per rule, oldest-expired
// sweep) so a spoofed-process flood cannot exhaust memory.
type CorrelationEngine struct {
	mu          sync.Mutex
	rules       []*CorrelationRule
	chain       map[string]map[string]*chainProgress // ruleID → entityKey → progress
	maxEntities int
	lastSweep   time.Time
}

// stateTTL: progress older than this (and outside any stage window) is swept.
const (
	correlationStateTTL  = 10 * time.Minute
	correlationSweepTick = time.Minute
)

func NewCorrelationEngine(rules ...*CorrelationRule) *CorrelationEngine {
	e := &CorrelationEngine{
		rules:       rules,
		chain:       make(map[string]map[string]*chainProgress),
		maxEntities: 100_000,
		lastSweep:   time.Now(),
	}
	for _, r := range rules {
		e.chain[r.ID] = make(map[string]*chainProgress)
	}
	return e
}

// Rules returns the engine's rules.
func (e *CorrelationEngine) Rules() []*CorrelationRule { return e.rules }

// Evaluate feeds one event; returns rule IDs whose chain COMPLETED on this
// event. After a completion the entity cools down for the rule's MaxSpan
// (the chain cannot restart), then recurring chains re-fire.
func (e *CorrelationEngine) Evaluate(ev CorrelationEvent) []string {
	rules := e.EvaluateRules(ev)
	if len(rules) == 0 {
		return nil
	}
	ids := make([]string, len(rules))
	for i, r := range rules {
		ids[i] = r.ID
	}
	return ids
}

// EvaluateRules is Evaluate returning the completed rules themselves.
func (e *CorrelationEngine) EvaluateRules(ev CorrelationEvent) []*CorrelationRule {
	var completed []*CorrelationRule
	for _, s := range e.Steps(ev) {
		if s.Completed {
			completed = append(completed, s.Rule)
		}
	}
	return completed
}

// Steps feeds one event and returns every chain it started, advanced or
// completed.
func (e *CorrelationEngine) Steps(ev CorrelationEvent) []CorrelationStep {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := ev.Timestamp
	if now.IsZero() {
		now = time.Now()
	}
	if now.Sub(e.lastSweep) >= correlationSweepTick {
		e.sweepLocked(now)
	}

	var steps []CorrelationStep
	for _, rule := range e.rules {
		entity := entityKey(rule, ev)
		progress := e.chain[rule.ID][entity] // nil = no open chain

		if progress != nil && progress.stage < 0 {
			if now.Before(progress.coolUntil) {
				continue // completed recently: no restart, no re-escalation
			}
			delete(e.chain[rule.ID], entity)
			progress = nil
		}

		// Stale chains cannot continue.
		if progress != nil && now.Sub(progress.lastAt) > correlationStateTTL+rule.MaxSpan {
			delete(e.chain[rule.ID], entity)
			progress = nil
		}

		// Try to continue an open chain with the NEXT stage first.
		if progress != nil {
			next := progress.stage + 1
			if next < len(rule.Stages) && stageMatches(rule, next, ev, progress.lastAt, now) {
				progress.stage = next
				progress.lastAt = now
				done := next == len(rule.Stages)-1
				if done {
					progress.stage = -1
					progress.coolUntil = now.Add(rule.MaxSpan)
				}
				steps = append(steps, CorrelationStep{Rule: rule, Stage: next, Completed: done})
				continue
			}
		}

		// Stage 0 always (re)starts the chain.
		if MatchConditions(ev, rule.Stages[0].Conditions) {
			m := e.chain[rule.ID]
			if _, exists := m[entity]; !exists {
				// Bounded state: evict an arbitrary open chain when at cap
				// (spoofed-entity flood cannot exhaust memory).
				for len(m) >= e.maxEntities {
					for other := range m {
						delete(m, other)
						break
					}
				}
			}
			m[entity] = &chainProgress{stage: 0, lastAt: now}
			steps = append(steps, CorrelationStep{Rule: rule, Stage: 0})
		}
	}
	return steps
}

// LiveChains lists the chain state that can still change a verdict at now,
// by rule ID and entity: open chains not yet stale and completions still
// cooling down (tests and diagnostics).
func (e *CorrelationEngine) LiveChains(now time.Time) map[string]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := map[string]string{}
	for _, rule := range e.rules {
		for entity, p := range e.chain[rule.ID] {
			switch {
			case p.stage < 0 && now.Before(p.coolUntil):
				out[rule.ID+"/"+entity] = "cool:" + p.coolUntil.String()
			case p.stage >= 0 && now.Sub(p.lastAt) <= correlationStateTTL+rule.MaxSpan:
				out[rule.ID+"/"+entity] = fmt.Sprintf("stage %d at %s", p.stage, p.lastAt)
			}
		}
	}
	return out
}

// stageMatches checks stage idx conditions plus the gap constraint against
// the previous stage timestamp (gap limit: stage.Within, else rule.MaxSpan).
func stageMatches(rule *CorrelationRule, idx int, ev CorrelationEvent, prevAt, now time.Time) bool {
	limit := rule.Stages[idx].Within
	if limit <= 0 {
		limit = rule.MaxSpan
	}
	// A step older than the one before it is no continuation (a host agent
	// reads two rings, so it can see them out of order).
	if now.Before(prevAt) || now.Sub(prevAt) > limit {
		return false
	}
	return MatchConditions(ev, rule.Stages[idx].Conditions)
}

// entityKey identifies the correlation scope for an event, on its host.
func entityKey(rule *CorrelationRule, ev CorrelationEvent) string {
	if rule.Entity == CorrelateByCgroup {
		return fmt.Sprintf("%s|cg:%d", ev.Host, ev.CgroupID)
	}
	return fmt.Sprintf("%s|p:%d:%d", ev.Host, ev.PID, ev.ProcessStartNS)
}

// sweepLocked drops chains whose last progress is outside any plausible
// window, and caps total state per rule.
func (e *CorrelationEngine) sweepLocked(now time.Time) {
	for _, rule := range e.rules {
		m := e.chain[rule.ID]
		for entity, p := range m {
			if now.Sub(p.lastAt) > correlationStateTTL+rule.MaxSpan {
				delete(m, entity)
			}
		}
		for len(m) > e.maxEntities {
			for entity := range m { // arbitrary eviction (map order)
				delete(m, entity)
				break
			}
		}
	}
	e.lastSweep = now
}

// ── Validation ───────────────────────────────────────────────────────────────

var destScopes = map[string]bool{
	DestScopePublic: true, DestScopePrivate: true, DestScopeLoopback: true,
	DestScopeLocal: true, DestScopeNone: true,
}

var correlationConditionFields = map[string]bool{
	"event_name": true, "category": true, "comm": true, "parent_comm": true,
	"filename": true, "severity": true, "addr": true, "dest_scope": true,
	"exe_verified": true,
}

var correlationConditionOps = map[string]bool{
	"eq": true, "neq": true, "in": true, "not_in": true, "starts_with": true,
	"starts_with_any": true, "contains": true,
}

// CorrelationVocabulary is what a chain may name, sorted: condition fields,
// operators, dest_scope values and actions (the dashboard's editor lists the
// same).
func CorrelationVocabulary() (fields, ops, destScopeValues, actions []string) {
	return slices.Sorted(maps.Keys(correlationConditionFields)), slices.Sorted(maps.Keys(correlationConditionOps)),
		slices.Sorted(maps.Keys(destScopes)), []string{CorrelationActionEscalate, CorrelationActionKill}
}

// ValidateCorrelationRule enforces the contract the engine can evaluate.
func ValidateCorrelationRule(r *CorrelationRule) error {
	if strings.TrimSpace(r.ID) == "" {
		return fmt.Errorf("id is required")
	}
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if r.Entity != CorrelateByProcess && r.Entity != CorrelateByCgroup {
		return fmt.Errorf("entity must be %q or %q", CorrelateByProcess, CorrelateByCgroup)
	}
	switch r.Action {
	case "", CorrelationActionEscalate, CorrelationActionKill:
	default:
		return fmt.Errorf("action must be %q or %q", CorrelationActionEscalate, CorrelationActionKill)
	}
	if r.MaxSpan <= 0 || r.MaxSpan > 30*time.Minute {
		return fmt.Errorf("max_span must be between 1ms and 30m")
	}
	if len(r.Stages) < 2 || len(r.Stages) > 8 {
		return fmt.Errorf("stages must be 2..8 (a one-stage chain is a plain detection rule)")
	}
	for si, st := range r.Stages {
		if len(st.Conditions) == 0 {
			return fmt.Errorf("stage %d: at least one condition required", si)
		}
		if si > 0 && (st.Within <= 0 || st.Within > r.MaxSpan) {
			return fmt.Errorf("stage %d: within must be 1ms..max_span", si)
		}
		for ci, cond := range st.Conditions {
			if !correlationConditionFields[cond.Field] {
				return fmt.Errorf("stage %d condition %d: unsupported field %q", si, ci, cond.Field)
			}
			if !correlationConditionOps[cond.Op] {
				return fmt.Errorf("stage %d condition %d: unsupported op %q", si, ci, cond.Op)
			}
			if cond.Value == nil {
				return fmt.Errorf("stage %d condition %d: value is required", si, ci)
			}
			if cond.Field == "severity" {
				if cond.Op != "eq" && cond.Op != "neq" {
					return fmt.Errorf("stage %d condition %d: severity supports eq (at least) and neq (below) only", si, ci)
				}
				if _, ok := ConditionSeverity(cond.Value); !ok {
					return fmt.Errorf("stage %d condition %d: severity must be a whole number 0..4", si, ci)
				}
			}
			if cond.Field == "exe_verified" {
				if cond.Op != "eq" && cond.Op != "neq" {
					return fmt.Errorf("stage %d condition %d: exe_verified supports eq and neq only", si, ci)
				}
				if _, ok := ConditionBool(cond.Value); !ok {
					return fmt.Errorf("stage %d condition %d: exe_verified must be true or false", si, ci)
				}
			}
			if cond.Op == "in" || cond.Op == "not_in" || cond.Op == "starts_with_any" {
				if ConditionStrings(cond.Value) == nil {
					return fmt.Errorf("stage %d condition %d: op %q requires a list value", si, ci, cond.Op)
				}
			}
			if cond.Field == "dest_scope" {
				vals := ConditionStrings(cond.Value)
				if vals == nil {
					vals = []string{ConditionString(cond.Value)}
				}
				for _, v := range vals {
					if !destScopes[v] {
						return fmt.Errorf("stage %d condition %d: dest_scope must be one of public, private, loopback, local, none", si, ci)
					}
				}
			}
		}
	}
	return nil
}
