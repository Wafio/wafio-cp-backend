package agentserver

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// beatingAgent is a connected WAF agent whose reports the test sends. What it is sent is lost while lose
// is above zero.
type beatingAgent struct {
	ruleAgent
	lose, sent atomic.Int64
	ss         *streamSession
}

func (a *beatingAgent) take(m *agentv1.ServerMessage) error {
	if m.GetBundle() != nil {
		a.sent.Add(1)
		if a.lose.Add(-1) >= 0 {
			return nil
		}
	}
	return a.ruleAgent.take(m)
}

func (a *beatingAgent) generation() int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.gen
}

// report is one heartbeat with the generation the agent has, and waits for what it causes.
func (a *beatingAgent) report(s *Server) {
	gen := a.generation()
	a.ss.catchUp(&gen)
	time.Sleep(time.Millisecond) // the push starts on its own goroutine
	for {
		s.bundlePush.mu.Lock()
		n := len(s.bundlePush.agents)
		s.bundlePush.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func (f *tlsDB) connectBeating(a *dbAgent) *beatingAgent {
	b := &beatingAgent{}
	h := &streamHandle{projectID: f.project, credentialID: "cred-" + a.id, agentName: a.name, agentKind: "waf", agentID: a.id, send: b.take}
	f.s.registerStream(h)
	b.ss = &streamSession{s: f.s, h: h}
	return b
}

// Two control planes on one database. Every change is saved through the one the agent is not connected
// to, or its bundle is lost: after two reports the agent has what the database holds.
func TestDBAgentThatIsBehindIsSentItsSettings(t *testing.T) {
	f := newTLSDB(t)
	ctx := context.Background()
	other := NewServer(f.repo, NewProjectBundleLoaderWithGoodBot(f.repo, nil), NewDecisionBroker())
	t.Cleanup(other.StopDecisionWriter)
	a := f.boundAgent("edge-behind@waf")
	app := f.app(a.id)
	agent := f.connectBeating(a)
	f.s.PushBundleToProject(f.project)
	wrong := 0
	for round := range 200 {
		name := fmt.Sprintf("r%d", round)
		f.exec(`DELETE FROM waf_custom_rules WHERE app_id = $1`, app)
		f.exec(`INSERT INTO waf_custom_rules (app_id, name, mode, action, enabled, condition_logic, conditions)
			VALUES ($1, $2, 'gui', 'block', true, 'and', '[{"field":"path","operator":"equals","value":"/x"}]')`, app, name)
		if err := f.repo.WAF.BumpBundleForApp(ctx, app); err != nil {
			t.Fatal(err)
		}
		if round%2 == 0 {
			other.PushBundleToProject(f.project)
		} else {
			agent.lose.Store(1)
			f.s.PushBundleToProject(f.project)
		}
		agent.report(f.s)
		if got := agent.has(); len(got) == 1 && got[0] == name {
			t.Fatalf("round %d: the agent had the change after one report, so nothing was lost", round)
		}
		agent.report(f.s)
		if got := agent.has(); len(got) != 1 || got[0] != name {
			wrong++
			t.Logf("round %d: the agent has %v, the database %s", round, got, name)
		}
	}
	if wrong > 0 {
		t.Errorf("the agent had other rules than the database in %d of 200 rounds", wrong)
	}
}

// An agent that refuses its settings, or cannot be sent them, is not sent them for ever, and the next
// change is sent as before.
func TestDBAgentThatRefusesItsSettingsIsLeftAlone(t *testing.T) {
	f := newTLSDB(t)
	ctx := context.Background()
	a := f.boundAgent("edge-refuses@waf")
	app := f.app(a.id)
	agent := f.connectBeating(a)
	agent.lose.Store(1 << 40)
	for change := range 2 {
		if err := f.repo.WAF.BumpBundleForApp(ctx, app); err != nil {
			t.Fatal(err)
		}
		agent.sent.Store(0)
		for range 40 {
			agent.report(f.s)
		}
		if got := agent.sent.Load(); got != maxResends {
			t.Errorf("change %d: sent again %d times in 40 reports, want %d", change, got, maxResends)
		}
	}
	// One that says nothing of its bundle, and one that has it, are sent nothing.
	agent.sent.Store(0)
	stored, err := f.repo.WAF.GetBundleGeneration(ctx, a.id)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		agent.ss.catchUp(nil)
		agent.ss.catchUp(&stored)
	}
	time.Sleep(50 * time.Millisecond)
	if got := agent.sent.Load(); got != 0 {
		t.Errorf("%d bundles sent to an agent that has its settings", got)
	}
}

// A bundle larger than an agent can receive is not sent: it would end the stream.
func TestDBBundleOverTheLimitIsNotSent(t *testing.T) {
	f := newTLSDB(t)
	a := f.boundAgent("edge-large@waf")
	app := f.app(a.id)
	agent := f.connectBeating(a)
	f.s.PushBundleToProject(f.project)
	if got := agent.sent.Load(); got != 1 {
		t.Fatalf("%d bundles sent, want 1", got)
	}
	f.exec(`INSERT INTO waf_custom_rules (app_id, name, mode, action, enabled, condition_logic, conditions)
		SELECT $1, 'large-' || n, 'gui', 'block', true, 'and', jsonb_build_array(jsonb_build_object('field', 'path', 'operator', 'equals', 'value', repeat('x', 1000000)))
		FROM generate_series(1, 5) n`, app)
	f.s.PushBundleToProject(f.project)
	f.s.sendInitialBundle(context.Background(), agent.ss.h, 1)
	if got := agent.sent.Load(); got != 1 {
		t.Errorf("%d bundles sent, the large one too", got)
	}
}
