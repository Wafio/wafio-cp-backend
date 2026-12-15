package tracefilter

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func engineEvent(name, filename string, at time.Time) CorrelationEvent {
	return CorrelationEvent{EventName: name, Filename: filename, Comm: "sh", ParentComm: "php-fpm", PID: 100, ProcessStartNS: 555, Timestamp: at}
}

func dropChmodExec(action string) *CorrelationRule {
	return &CorrelationRule{
		ID: "drop", Name: "Drop_Chmod_Exec", Entity: CorrelateByProcess, MaxSpan: 5 * time.Minute, Action: action,
		Stages: []CorrelationStage{
			{Conditions: []CorrelationCondition{{Field: "event_name", Op: "eq", Value: "openat"}, {Field: "filename", Op: "starts_with", Value: "/tmp/"}}},
			{Within: time.Minute, Conditions: []CorrelationCondition{{Field: "event_name", Op: "eq", Value: "chmod"}}},
			{Within: time.Minute, Conditions: []CorrelationCondition{{Field: "event_name", Op: "eq", Value: "execve"}}},
		},
	}
}

func TestCorrelationStepsReportEachStage(t *testing.T) {
	e := NewCorrelationEngine(dropChmodExec(CorrelationActionKill))
	base := time.Now()
	for i, want := range []struct {
		name      string
		stage     int
		completed bool
	}{{"openat", 0, false}, {"chmod", 1, false}, {"execve", 2, true}} {
		steps := e.Steps(engineEvent(want.name, "/tmp/x", base.Add(time.Duration(i)*time.Second)))
		if len(steps) != 1 || steps[0].Stage != want.stage || steps[0].Completed != want.completed || !steps[0].Rule.Kills() {
			t.Fatalf("%s: steps %+v", want.name, steps)
		}
	}
	if steps := e.Steps(engineEvent("execve", "", base.Add(4*time.Second))); len(steps) != 0 {
		t.Fatalf("a completed chain cools down: %+v", steps)
	}
}

// Ingest runs every host of a project through one engine: steps on two hosts
// with the same cgroup id (or PID and start) are two entities, not one chain.
func TestCorrelationEntityIsPerHost(t *testing.T) {
	for _, entity := range []string{CorrelateByCgroup, CorrelateByProcess} {
		rule := dropChmodExec(CorrelationActionEscalate)
		rule.Entity = entity
		e := NewCorrelationEngine(rule)
		base := time.Now()
		step := func(host, name string, i int) []string {
			ev := engineEvent(name, "/tmp/x", base.Add(time.Duration(i)*time.Second))
			ev.Host, ev.CgroupID = host, 4242
			return e.Evaluate(ev)
		}
		step("agent-a", "openat", 0)
		step("agent-b", "chmod", 1)
		if got := step("agent-b", "execve", 2); len(got) != 0 {
			t.Fatalf("%s: chain completed across hosts: %v", entity, got)
		}
		step("agent-a", "chmod", 3)
		if got := step("agent-a", "execve", 4); len(got) != 1 {
			t.Fatalf("%s: chain on one host did not complete: %v", entity, got)
		}
	}
}

func TestCorrelationBoundedState(t *testing.T) {
	rule := &CorrelationRule{
		ID: "one-stage", Entity: CorrelateByProcess, MaxSpan: time.Hour,
		Stages: []CorrelationStage{{Conditions: []CorrelationCondition{{Field: "event_name", Op: "eq", Value: "openat"}}}},
	}
	e := NewCorrelationEngine(rule)
	e.maxEntities = 64
	base := time.Now()
	for i := 0; i < 4096; i++ {
		ev := engineEvent("openat", "", base)
		ev.PID = uint32(i)
		e.Evaluate(ev)
	}
	e.mu.Lock()
	size := len(e.chain["one-stage"])
	e.mu.Unlock()
	if size > 64 {
		t.Fatalf("state grew to %d entities, cap 64", size)
	}
}

func TestCorrelationEnforcementMessage(t *testing.T) {
	msg := BuildCorrelationEnforcement([]*CorrelationRule{dropChmodExec(CorrelationActionKill), dropChmodExec(""), nil})
	rules, dropped, err := ParseCorrelationEnforcement(msg)
	if err != nil || dropped != 0 || len(rules) != 1 || !rules[0].Kills() {
		t.Fatalf("round trip: %v %d %+v", err, dropped, rules)
	}
	// A parsed rule still matches: JSON turns list values into []any.
	e := NewCorrelationEngine(rules...)
	base := time.Now()
	e.Steps(engineEvent("openat", "/tmp/x", base))
	e.Steps(engineEvent("chmod", "/tmp/x", base.Add(time.Second)))
	if got := e.EvaluateRules(engineEvent("execve", "", base.Add(2*time.Second))); len(got) != 1 {
		t.Fatalf("parsed chain did not complete: %v", got)
	}
	for name, bad := range map[string]string{"empty": ``, "no list": `{}`, "not json": `{"rules":`} {
		if _, _, err := ParseCorrelationEnforcement([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// One rule a newer control plane or a broken row produced is left out;
	// the valid one stands.
	good, _ := json.Marshal(dropChmodExec(CorrelationActionKill))
	mixed := `{"rules":[` + string(good) + `,{"id":"a","name":"a","entity":"process","action":"kill","max_span":60000000000,"stages":[]},` +
		`{"id":"b","name":"b","entity":"process","max_span":60000000000,"stages":[{"conditions":[{"field":"event_name","op":"eq","value":"x"}]},{"within":1000000000,"conditions":[{"field":"event_name","op":"eq","value":"y"}]}]}]}`
	rules, dropped, err = ParseCorrelationEnforcement([]byte(mixed))
	if err != nil || len(rules) != 1 || dropped != 2 {
		t.Errorf("mixed: %v %d rules, %d dropped", err, len(rules), dropped)
	}
	if got := string(BuildCorrelationEnforcement(nil)); got != `{"rules":[]}` {
		t.Errorf("no kill chain: %s", got)
	}
	// An oversized kill chain is refused when saved and never sent.
	big := dropChmodExec(CorrelationActionKill)
	list := make([]string, 0, 4000)
	for i := 0; i < 4000; i++ {
		list = append(list, "/very/long/path/name")
	}
	big.Stages[0].Conditions = append(big.Stages[0].Conditions, CorrelationCondition{Field: "filename", Op: "in", Value: list})
	if err := ValidateKillChain(big); err == nil {
		t.Error("oversized kill chain passed ValidateKillChain")
	}
	if got := string(BuildCorrelationEnforcement([]*CorrelationRule{big})); got != `{"rules":[]}` {
		t.Errorf("oversized chain sent: %d bytes", len(got))
	}
}

// A step older than the one before it does not continue the chain.
func TestCorrelationRejectsReversedSteps(t *testing.T) {
	e := NewCorrelationEngine(dropChmodExec(CorrelationActionKill))
	base := time.Now()
	e.Steps(engineEvent("openat", "/tmp/x", base))
	if steps := e.Steps(engineEvent("chmod", "", base.Add(-time.Second))); len(steps) != 0 {
		t.Fatalf("a step before stage 0 advanced the chain: %+v", steps)
	}
}

func TestValidateCorrelationRuleAction(t *testing.T) {
	r := dropChmodExec("block")
	if err := ValidateCorrelationRule(r); err == nil || !strings.Contains(err.Error(), "action") {
		t.Errorf("unknown action: %v", err)
	}
	for _, a := range []string{"", CorrelationActionEscalate, CorrelationActionKill} {
		if err := ValidateCorrelationRule(dropChmodExec(a)); err != nil {
			t.Errorf("action %q: %v", a, err)
		}
	}
}

// The agent's view of an event is ingest's: a suppressed event is dropped
// before correlation, the others carry the classified fields.
func TestCorrelationViewSuppressesAsIngest(t *testing.T) {
	msg, _ := BuildTraceForwardFilter([]DetectionRule{{ID: "quiet", Enabled: true, Action: "suppress",
		Conditions: []RuleCondition{{Field: "comm", Op: "eq", Value: "backupd"}}}}, nil)
	f, _, err := ParseTraceForwardFilter(msg)
	if err != nil {
		t.Fatal(err)
	}
	if _, suppressed, ok := f.CorrelationView([]byte(`{"event_name":"openat","comm":"backupd","filename":"/etc/shadow"}`), time.Now()); !ok || !suppressed {
		t.Errorf("suppressed event: suppressed=%t ok=%t", suppressed, ok)
	}
	ev, suppressed, ok := f.CorrelationView([]byte(`{"event_name":"openat","comm":"cat","filename":"/etc/shadow","pid":7}`), time.Now())
	if !ok || suppressed || ev.Comm != "cat" || ev.PID != 7 {
		t.Errorf("kept event: %+v suppressed=%t ok=%t", ev, suppressed, ok)
	}
	var none *TraceForwardFilter
	if _, suppressed, ok := none.CorrelationView([]byte(`{"event_name":"openat","comm":"backupd"}`), time.Now()); !ok || suppressed {
		t.Errorf("no filter: suppressed=%t ok=%t", suppressed, ok)
	}
	if _, _, ok := none.CorrelationView([]byte(`{`), time.Now()); ok {
		t.Error("undecodable event ok")
	}
}
