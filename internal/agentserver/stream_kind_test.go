package agentserver

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/protobuf/proto"
)

// Each kind of agent reports its own things: what only a WAF agent sends counts from no host agent,
// and the telemetry of a host counts from no WAF agent.
func TestStreamTakesOnlyTheMessagesOfItsKind(t *testing.T) {
	env := newE2EEnv(t)
	var batches atomic.Int32
	env.s.EBPFIngest = func(_ context.Context, _, agentID, _ string, _ []byte) error {
		if agentID != e2eHostAgentID {
			t.Errorf("host telemetry stored for agent %q", agentID)
		}
		batches.Add(1)
		return nil
	}
	client := env.dial(t, &env.pki.clientCert)
	sub := env.s.Broker.Subscribe(e2eProject, 8)
	defer env.s.Broker.Unsubscribe(sub)

	send := func(st agentv1.AgentControl_StreamClient, uri string) {
		t.Helper()
		for _, m := range []*agentv1.AgentMessage{
			{Kind: &agentv1.AgentMessage_Decision{Decision: &agentv1.WAFDecisionEvent{
				TsUnix: time.Now().Unix(), AppId: "11111111-2222-3333-4444-555555555555", Uri: uri,
				RemoteIp: "203.0.113.9", Action: "block", Categories: []string{"SEMANTIC_SQL"},
			}}},
			{Kind: &agentv1.AgentMessage_Heartbeat{Heartbeat: &agentv1.Heartbeat{EnginePanicsTotal: proto.Uint64(2)}}},
			{Kind: &agentv1.AgentMessage_Ack{Ack: &agentv1.CommandAck{CommandId: "ebpf:telemetry", Ok: true, Error: `{}`}}},
		} {
			if err := st.Send(m); err != nil {
				t.Fatal(err)
			}
		}
	}

	host, cancelHost := openHello(t, client, e2eHostAgent)
	defer cancelHost()
	send(host, "/from-the-host-agent")
	// The batch comes last, so what came before it has been handled.
	waitUntil(t, "the batch of the host agent", func() bool { return batches.Load() == 1 })

	waf, cancelWAF := openHello(t, client, e2eAgent)
	defer cancelWAF()
	send(waf, "/from-the-waf-agent")
	select {
	case ev := <-sub.Ch:
		if ev.GetUri() != "/from-the-waf-agent" {
			t.Fatalf("a decision of %s was published", ev.GetUri())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the decision of the WAF agent was not published")
	}
	waitUntil(t, "the decision and the health of the WAF agent", func() bool {
		env.health.mu.Lock()
		defer env.health.mu.Unlock()
		return len(env.ins.snapshot()) == 1 && len(env.health.calls) == 1
	})
	if row := env.ins.snapshot()[0][0]; row.AgentID != e2eAgentID {
		t.Fatalf("decision stored for agent %q", row.AgentID)
	}
	if env.health.calls[0].agentID != e2eAgentID {
		t.Fatalf("health stored for agent %q", env.health.calls[0].agentID)
	}
	if n := batches.Load(); n != 1 {
		t.Fatalf("%d host telemetry batches, want 1", n)
	}
}
