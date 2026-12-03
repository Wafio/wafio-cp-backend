package agentserver

import (
	"sync"
	"testing"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// The kill chains go to every host agent stream of the project that reports
// the feature; older agents, WAF agents and other projects get nothing.
func TestPushCorrelationEnforcementOnlyToAgentsWithTheFeature(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]*agentv1.ServerMessage{}
	handle := func(cred, kind, project string, features ...string) *streamHandle {
		return &streamHandle{agentKind: kind, projectID: project, ebpfAgentID: cred, credentialID: cred, features: features,
			send: func(m *agentv1.ServerMessage) error {
				mu.Lock()
				got[cred] = append(got[cred], m)
				mu.Unlock()
				return nil
			}}
	}
	feature := tracefilter.CorrelationEnforcementFeature
	s := &Server{streams: map[string]*streamHandle{
		"a1":            handle("a1", "host", "p1", feature),
		"a2":            handle("a2", "ebpf", "p1", "telemetry_demand", feature),
		"old":           handle("old", "host", "p1", "telemetry_demand"),
		"waf":           handle("waf", "waf", "p1", feature),
		"other-project": handle("other-project", "host", "p2", feature),
	}}
	body := []byte(`{"rules":[]}`)
	asked := ""
	s.CorrelationEnforcement = func(projectID string) []byte {
		mu.Lock() // built on each stream's goroutine
		asked = projectID
		mu.Unlock()
		return body
	}
	s.PushCorrelationEnforcement("p1")
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(got["a1"]) + len(got["a2"])
		mu.Unlock()
		if n == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond) // a stray send to another stream would land by now
	mu.Lock()
	defer mu.Unlock()
	if asked != "p1" {
		t.Errorf("message built for %q", asked)
	}
	for cred, msgs := range got {
		if cred != "a1" && cred != "a2" {
			t.Errorf("%s received %d messages", cred, len(msgs))
		}
	}
	for _, cred := range []string{"a1", "a2"} {
		if len(got[cred]) != 1 {
			t.Fatalf("%s received %d messages, want 1", cred, len(got[cred]))
		}
		b := got[cred][0].GetBundle()
		if b.GetCommandId() != tracefilter.CorrelationEnforcementCommandID || string(b.GetBundleJson()) != string(body) {
			t.Errorf("%s: %+v", cred, b)
		}
	}
}
