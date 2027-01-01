package application

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// emptyBehaviour is a store that holds nothing yet.
type emptyBehaviour struct {
	err   error
	calls int
}

func (e *emptyBehaviour) Behaviour(_ context.Context, _ domain.BehaviourQuery, decide func(*domain.BehaviourState) []*domain.BehaviourReport) error {
	e.calls++
	if e.err != nil {
		return e.err
	}
	decide(&domain.BehaviourState{Alerts: true, Services: map[string]*domain.BehaviourService{},
		Entries: map[tracefilter.ListKey]*domain.BehaviourEntry{}, Accepted: map[tracefilter.ListKey]bool{},
		Groups: map[string]*domain.BehaviourOpenGroup{}})
	return nil
}

func TestJudgeBehaviour(t *testing.T) {
	high := 3
	rules := &traceRuleSet{projectID: "project", hostID: "host", rules: []domain.DetectionRule{{
		ID: "check", BuiltIn: true, Enabled: true, Action: domain.RuleActionEscalate, SeverityOverride: &high,
		Conditions: []domain.RuleCondition{{Field: tracefilter.BehaviourField, Op: "eq", Value: tracefilter.CheckScriptHost}},
	}}}
	// curl started by PHP, once with a row and once dropped by the noise filter, and a start nothing looks for.
	curl := TraceEventPayload{EventName: "execve", Category: "process", Unit: "php-fpm.service", UID: 33, Comm: "php-fpm",
		ExePath: "/usr/sbin/php-fpm8.3", Filename: "/usr/bin/curl", Severity: 1, PID: 1}
	other := curl
	other.PID = 2
	plain := TraceEventPayload{EventName: "exec_exit", Category: "process", Unit: "app.service", Comm: "foo", ExePath: "/usr/bin/foo", PID: 3}
	judge := func(s *HostTelemetryIngest, events []TraceEventPayload, judged ...judgedEvent) traceBatch {
		b := traceBatch{detectionHits: map[string]int{}, judged: judged}
		b.rows = appendTraceRow(nil, &events[0], time.Now())
		b.ruleIDs = []string{""}
		_ = s.judgeBehaviour(context.Background(), "agent", rules, &HostTelemetryPayload{TraceEvents: events}, &b, false)
		return b
	}

	store := &emptyBehaviour{}
	b := judge(&HostTelemetryIngest{Behaviour: store}, []TraceEventPayload{curl, other}, judgedEvent{0, 0}, judgedEvent{1, -1})
	if len(b.rows) != 2 || len(b.ruleIDs) != 2 || b.rows[0].Severity != 3 || b.rows[1].Severity != 3 || b.rows[1].SeverityName != "high" {
		t.Fatalf("rows %+v", b.rows)
	}
	if b.detectionHits["check"] != 2 {
		t.Fatalf("hits %v", b.detectionHits)
	}

	// A store that fails changes nothing.
	b = judge(&HostTelemetryIngest{Behaviour: &emptyBehaviour{err: errors.New("down")}}, []TraceEventPayload{curl}, judgedEvent{0, 0})
	if b.rows[0].Severity != 1 || len(b.detectionHits) != 0 {
		t.Fatalf("after a failure: %+v %v", b.rows, b.detectionHits)
	}

	// What is known already does not ask the store again.
	store = &emptyBehaviour{}
	s := &HostTelemetryIngest{Behaviour: store}
	for range 3 {
		judge(s, []TraceEventPayload{plain}, judgedEvent{0, 0})
	}
	if store.calls != 1 {
		t.Fatalf("%d store calls for the same start", store.calls)
	}
}
