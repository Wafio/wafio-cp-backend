package agentserver

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

const (
	appliesOtherProtocols = `{"firewall_features":["other_protocols"]}`
	appliesNone           = `{"firewall_features":[]}`
)

// choicesAgent is a host agent row with the state of otherProtocolsState and the given host info.
func choicesAgent(t *testing.T, hostInfo string) (s *Server, repo *repository.Repository, project, id string) {
	t.Helper()
	dsn := os.Getenv("TEST_DB_URL")
	if dsn == "" {
		t.Skip("TEST_DB_URL not set")
	}
	ctx := context.Background()
	repo, err := repository.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(repo.Close)
	project, user := dbfixture.SeedProject(t, repo.DB)
	id = uuid.NewString()
	if _, err := repo.DB.Exec(ctx, `INSERT INTO agents (id,user_id,project_id,name,kind,host_info,desired_state)
		VALUES ($1,$2,$3,'choices','host',$4::jsonb,$5::jsonb)`, id, user, project, hostInfo, otherProtocolsState); err != nil {
		t.Fatal(err)
	}
	return NewServer(repo, nil, NewDecisionBroker()), repo, project, id
}

// choicesStream registers a stream of the agent and returns what it is sent.
func choicesStream(s *Server, key, project, id string, features ...string) (*streamHandle, <-chan *agentv1.BundleUpdate) {
	sent := make(chan *agentv1.BundleUpdate, 16)
	h := &streamHandle{agentKind: "host", projectID: project, ebpfAgentID: id, agentName: "choices", features: features,
		send: func(m *agentv1.ServerMessage) error { sent <- m.GetBundle(); return nil }}
	s.streams[key] = h
	return h, sent
}

func nextBundle(t *testing.T, sent <-chan *agentv1.BundleUpdate) *agentv1.BundleUpdate {
	t.Helper()
	select {
	case b := <-sent:
		return b
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was sent")
		return nil
	}
}

func holdsProtocolRules(b *agentv1.BundleUpdate) bool {
	return strings.Contains(string(b.GetBundleJson()), `"port":0`) &&
		strings.Contains(string(b.GetBundleJson()), `"other_protocols_ingress":"essential"`)
}

// The stored report answers until the stream reports; then every change of the report, down and
// up again, sends the state of the same generation with or without the protocol parts.
func TestDBOtherProtocolsFollowTheAgentsReport(t *testing.T) {
	s, repo, project, id := choicesAgent(t, appliesOtherProtocols)
	h, sent := choicesStream(s, "a", project, id)
	state, err := repo.EBPF.GetDesiredState(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	s.SendEBPFStateViaGRPC(id, project, state)
	first := nextBundle(t, sent)
	if !holdsProtocolRules(first) {
		t.Fatalf("stored features not read: %s", first.GetBundleJson())
	}

	ss := &streamSession{s: s, h: h, touchLive: func() {}, live: &liveStream{hostRevoked: make(chan struct{})},
		agentKey: id, beatEvery: time.Millisecond}
	for _, step := range []struct {
		name, report string
		applies      bool
	}{
		{"first report", appliesOtherProtocols, true},
		{"downgrade", appliesNone, false},
		{"upgrade", appliesOtherProtocols, true},
	} {
		ss.noteHeartbeat(&agentv1.Heartbeat{HostInfoJson: []byte(step.report)})
		b := nextBundle(t, sent)
		if holdsProtocolRules(b) != step.applies || strings.Contains(string(b.GetBundleJson()), `"port":0`) != step.applies {
			t.Fatalf("%s: %s", step.name, b.GetBundleJson())
		}
		if b.GetGeneration() != first.GetGeneration() {
			t.Fatalf("%s: generation %d, want %d", step.name, b.GetGeneration(), first.GetGeneration())
		}
	}
	ss.noteHeartbeat(&agentv1.Heartbeat{HostInfoJson: []byte(appliesOtherProtocols)})
	select {
	case b := <-sent:
		t.Fatalf("sent again for the same report: %s", b.GetBundleJson())
	case <-time.After(200 * time.Millisecond):
	}
}

// Each stream of one host gets the coverage it lists.
func TestDBTraceCoverageFollowsEachStream(t *testing.T) {
	s, repo, project, id := choicesAgent(t, appliesNone)
	policy := 1
	if _, err := repo.EBPF.UpsertTracePolicy(context.Background(), &repository.TracePolicyRow{AgentID: id, PolicyID: &policy,
		Name: "p", Enabled: true, EventTypes: []string{"execve"}, MinSeverity: "low", MatchComm: "nc", MatchCommMode: "word",
		Action: "kill", EnforcementCoverage: "full"}); err != nil {
		t.Fatal(err)
	}
	_, newer := choicesStream(s, "new", project, id, "enforcement_coverage")
	_, older := choicesStream(s, "old", project, id)
	s.pushTracePoliciesOnce(id, project)
	if got := string(nextBundle(t, newer).GetBundleJson()); !strings.Contains(got, `"enforcement_coverage":"full"`) {
		t.Errorf("stream with the feature: %s", got)
	}
	if got := string(nextBundle(t, older).GetBundleJson()); strings.Contains(got, "enforcement_coverage") || !strings.Contains(got, `"name":"p"`) {
		t.Errorf("stream without the feature: %s", got)
	}
}
