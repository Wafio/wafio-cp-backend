package agentserver

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/engine"
	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

const (
	sharedCred = "cred-shared"
	wafIDA     = "0a000000-0000-4000-8000-000000000001"
	wafIDB     = "0a000000-0000-4000-8000-000000000002"
	hostIDA    = "0a000000-0000-4000-8000-00000000000a"
	hostIDB    = "0a000000-0000-4000-8000-00000000000b"
)

type namedBundles struct{}

func (namedBundles) LoadBundle(context.Context, string, string) ([]byte, int64, error) {
	return []byte(`{}`), 1, nil
}

// anyAgentEdge gives every WAF agent the same waiting purge.
type anyAgentEdge struct{ *fakeEdgeStore }

func (anyAgentEdge) PendingCachePurges(context.Context, string, string, string) ([]repository.CachePurge, error) {
	return []repository.CachePurge{{ID: purgeA, AppID: edgeTestApp, Scope: "app", State: "pending"}}, nil
}

// sharedFleet is two hosts on one project credential, each with a WAF agent and a host agent,
// registered in the order waf-a, waf-b, host-a, host-b.
type sharedFleet struct {
	s       *Server
	handles map[string]*streamHandle
	logs    map[string]*sentLog
}

func (f *sharedFleet) add(name, host, kind, id string, features ...string) {
	log := &sentLog{}
	h := &streamHandle{
		projectID: e2eProject, credentialID: sharedCred, agentName: host, hostname: host, peerIP: host,
		agentKind: kind, agentID: id, features: features, send: log.send, connectedAt: time.Now(),
	}
	if kind == "host" {
		h.ebpfAgentID = id
	}
	f.handles[name], f.logs[name] = h, log
	f.s.registerStream(h)
}

func newSharedFleet() *sharedFleet {
	s := NewServer(nil, namedBundles{}, NewDecisionBroker())
	s.edge = anyAgentEdge{&fakeEdgeStore{}}
	s.CorrelationEnforcement = func(string) []byte { return []byte(`{}`) }
	f := &sharedFleet{s: s, handles: map[string]*streamHandle{}, logs: map[string]*sentLog{}}
	host := []string{telemetryDemandFeature, domain.TraceForwardFilterFeature, tracefilter.CorrelationEnforcementFeature}
	f.add("waf-a", "edge-a", "waf", wafIDA, engine.FeatureEdgeCache)
	f.add("waf-b", "edge-b", "waf", wafIDB, engine.FeatureEdgeCache)
	f.add("host-a", "edge-a", "host", hostIDA, host...)
	f.add("host-b", "edge-b", "host", hostIDB, host...)
	return f
}

// reaches runs push and reports an error unless exactly the streams of want got a message.
func (f *sharedFleet) reaches(t *testing.T, push func(), want ...string) {
	t.Helper()
	for _, l := range f.logs {
		l.mu.Lock()
		l.msgs = nil
		l.mu.Unlock()
	}
	push()
	reached := func() []string {
		var out []string
		for name, l := range f.logs {
			l.mu.Lock()
			if len(l.msgs) > 0 {
				out = append(out, name)
			}
			l.mu.Unlock()
		}
		slices.Sort(out)
		return out
	}
	slices.Sort(want)
	for deadline := time.Now().Add(300 * time.Millisecond); !slices.Equal(reached(), want) && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if got := reached(); !slices.Equal(got, want) {
		t.Errorf("reached %v, want %v", got, want)
	}
}

// Every kind of push reaches every agent of a shared credential, not only the one that connected last.
func TestDBPushReachesEveryStreamOfASharedCredential(t *testing.T) {
	f := newSharedFleet()
	s := f.s
	s.BlockWindow.Record(BlockEntry{ID: "entry", ProjectID: e2eProject, AgentID: wafIDA, Key: "ip", UnblockType: "login_scope", UnblockKey: "ip", BlockedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute)})

	for _, tc := range []struct {
		name string
		push func()
		want []string
	}{
		{"waf bundle", func() { s.PushBundleToProject(e2eProject) }, []string{"waf-a", "waf-b"}},
		{"waf bundle of every project", s.PushBundleToAll, []string{"waf-a", "waf-b"}},
		{"host firewall state", func() { s.SendEBPFStateViaGRPC(hostIDA, e2eProject, json.RawMessage(`{"_revision":"1"}`)) }, []string{"host-a"}},
		{"fetch security data", func() { s.BroadcastFetchSecurityData(nil, false) }, []string{"host-a", "host-b", "waf-a", "waf-b"}},
		{"correlation enforcement", func() { s.PushCorrelationEnforcement(e2eProject) }, []string{"host-a", "host-b"}},
		{"trace forward filter", func() { s.PushTraceForwardFilter(e2eProject, hostIDA, []byte(`{}`)) }, []string{"host-a"}},
		{"live telemetry demand", func() { s.RequestLiveTelemetry(e2eProject, hostIDA) }, []string{"host-a"}},
		{"cache purge", func() { s.DeliverCachePurges(e2eProject, edgeTestApp) }, []string{"waf-a", "waf-b"}},
		{"unblock", func() {
			if _, err := s.RequestUnblock(e2eProject, wafIDA, "entry"); err != nil {
				t.Error(err)
			}
		}, []string{"waf-a"}},
	} {
		t.Run(tc.name, func(t *testing.T) { f.reaches(t, tc.push, tc.want...) })
	}

	t.Run("trace policies", func(t *testing.T) {
		dsn := os.Getenv("TEST_DB_URL")
		if dsn == "" {
			t.Skip("TEST_DB_URL not set")
		}
		repo, err := repository.New(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer repo.Close()
		// A fleet of its own: the pushes above leave goroutines that read their server's Repo.
		f := newSharedFleet()
		f.s.Repo = repo
		f.reaches(t, func() { f.s.PushTracePoliciesViaGRPC(hostIDA, e2eProject) }, "host-a")
	})

	t.Run("trace filter targets", func(t *testing.T) {
		if got := s.TraceForwardAgents(e2eProject); len(got) != 2 {
			t.Errorf("targets = %v, want both host agents", got)
		}
	})
	t.Run("component status", func(t *testing.T) {
		for _, h := range f.handles {
			s.setAgentComponentStatus(h, map[string]AgentComponentInfo{"ja4": {Exists: true}})
		}
		if got := s.GetAgentComponentStatusPerAgent(); len(got) != 4 {
			t.Errorf("%d agents with component status, want 4", len(got))
		}
	})
	t.Run("connections and counts", func(t *testing.T) {
		if got := s.Connections(e2eProject); len(got) != 4 {
			t.Errorf("%d connections, want 4", len(got))
		}
		if got := s.StreamCounts(); got["waf"] != 2 || got["host"] != 2 {
			t.Errorf("stream counts = %v, want waf 2 and host 2", got)
		}
	})
	t.Run("apply state", func(t *testing.T) {
		if _, ok := s.AgentBundleStatus(wafIDA, e2eProject)["waf_config"]; !ok {
			t.Error("no bundle state for the older WAF agent")
		}
		s.SendEBPFStateViaGRPC(hostIDA, e2eProject, json.RawMessage(`{"_revision":"2"}`))
		if _, ok := s.EBPFStateSummaries(e2eProject)[hostIDA]; !ok {
			t.Error("no firewall state for the older host agent")
		}
	})
	t.Run("after the last one left", func(t *testing.T) {
		s.unregisterStream(f.handles["host-b"])
		f.reaches(t, func() { s.BroadcastFetchSecurityData(nil, false) }, "host-a", "waf-a", "waf-b")
	})
}

// A new process of one agent takes its predecessor's place and no other agent's. Whichever of the
// two closes, the one left is the push target.
func TestReloadReplacesItsPredecessorOnly(t *testing.T) {
	f := newSharedFleet()
	s := f.s
	push := func() { s.BroadcastFetchSecurityData(nil, false) }
	report := func(name string, size int64) {
		s.setAgentComponentStatus(f.handles[name], map[string]AgentComponentInfo{"ja4": {Exists: true, SizeBytes: size}})
	}
	reload := func(name string) { f.add(name, "edge-a", "waf", wafIDA, engine.FeatureEdgeCache) }
	shown := func(want int64) {
		t.Helper()
		reports := s.GetAgentComponentStatusPerAgent()
		if len(reports) != 1 || reports[0].Components["ja4"].SizeBytes != want {
			t.Errorf("reports = %+v, want one of size %d", reports, want)
		}
	}
	report("waf-a", 1)
	reload("waf-a2")
	f.reaches(t, push, "host-a", "host-b", "waf-a2", "waf-b")
	shown(1) // until the new process has reported
	report("waf-a2", 2)
	report("waf-a", 9) // a late report of the old process is not shown
	shown(2)
	s.unregisterStream(f.handles["waf-a"])
	f.reaches(t, push, "host-a", "host-b", "waf-a2", "waf-b")

	reload("waf-a3")
	reload("waf-a4")
	s.unregisterStream(f.handles["waf-a3"]) // the middle one
	f.reaches(t, push, "host-a", "host-b", "waf-a4", "waf-b")
	s.unregisterStream(f.handles["waf-a4"])
	// The older stream is sent the current state; the purge comes last.
	waitUntil(t, "the state for waf-a2", func() bool { return len(f.logs["waf-a2"].purges()) == 1 })
	f.reaches(t, push, "host-a", "host-b", "waf-a2", "waf-b")
	s.unregisterStream(f.handles["waf-a2"])
	s.unregisterStream(f.handles["waf-a2"]) // a second call changes nothing
	f.reaches(t, push, "host-a", "host-b", "waf-b")
	for _, name := range []string{"host-a", "host-b", "waf-b"} {
		s.unregisterStream(f.handles[name])
	}
	if len(s.streams) != 0 {
		t.Errorf("%d agents left registered", len(s.streams))
	}
}

// What was pushed while a newer process was registered never reached the older one, which is
// sent the current state when it is the push target again.
func TestStreamThatTakesOverAgainIsSentTheCurrentState(t *testing.T) {
	f := newSharedFleet()
	s := f.s
	f.add("waf-a2", "edge-a", "waf", wafIDA, engine.FeatureEdgeCache)
	f.add("host-a2", "edge-a", "host", hostIDA, telemetryDemandFeature, tracefilter.CorrelationEnforcementFeature)
	f.reaches(t, func() { s.unregisterStream(f.handles["waf-a2"]) }, "waf-a")
	f.reaches(t, func() { s.unregisterStream(f.handles["host-a2"]) }, "host-a")
	waitUntil(t, "demand and kill chains", func() bool {
		f.logs["host-a"].mu.Lock()
		defer f.logs["host-a"].mu.Unlock()
		return len(f.logs["host-a"].msgs) == 2
	})
}

// closingBundles closes the stream that asks, as a revocation does while its bundle is loaded.
type closingBundles struct{ closed *atomic.Bool }

func (c closingBundles) LoadBundle(context.Context, string, string) ([]byte, int64, error) {
	c.closed.Store(true)
	return []byte(`{}`), 1, nil
}

func TestClosedStreamIsSentNoState(t *testing.T) {
	f := newSharedFleet()
	// Closed before the registry hands it the pushes again: nothing at all.
	f.handles["host-a"].open = func() bool { return false }
	f.reaches(t, func() { f.s.resumeStream(f.handles["host-a"]) })
	// Closed while its bundle was loaded: no bundle.
	var closed atomic.Bool
	f.s.BundleLoader = closingBundles{&closed}
	f.handles["waf-a"].open = func() bool { return !closed.Load() }
	f.reaches(t, func() { f.s.resumeStream(f.handles["waf-a"]) })
}

func TestDBTakeoverSendsTheFirewallState(t *testing.T) {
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
	var agentID string
	if err := repo.DB.QueryRow(ctx, `INSERT INTO agents(user_id,project_id,name,kind)
		VALUES($1,$2,'edge','host') RETURNING id::text`, user, project).Scan(&agentID); err != nil {
		t.Fatal(err)
	}
	s := NewServer(nil, nil, NewDecisionBroker())
	s.Repo = repo
	var states atomic.Int64
	stream := func() *streamHandle {
		h := &streamHandle{projectID: project, credentialID: "c", agentName: "edge", agentKind: "host", agentID: agentID, ebpfAgentID: agentID}
		h.send = func(m *agentv1.ServerMessage) error {
			if b := m.GetBundle(); strings.Contains(string(b.GetBundleJson()), `"ebpf_state"`) {
				states.Add(1)
				h.recordHostBundleAck(&agentv1.CommandAck{CommandId: b.GetCommandId(), Ok: true})
			}
			return nil
		}
		s.registerStream(h)
		return h
	}
	stream()
	s.unregisterStream(stream())
	waitUntil(t, "the firewall state", func() bool { return states.Load() == 1 })
}

// Streams of one credential are one agent only when nothing tells them apart.
func TestStreamsAreToldApart(t *testing.T) {
	for what, change := range map[string]func(*streamHandle){
		"host name":  func(h *streamHandle) { h.hostname = "other" },
		"agent name": func(h *streamHandle) { h.agentName = "other" },
		"address":    func(h *streamHandle) { h.peerIP = "other" },
		"kind":       func(h *streamHandle) { h.agentKind = "host" },
	} {
		first := streamHandle{credentialID: "c", agentKind: "waf", hostname: "h", agentName: "a", peerIP: "ip"}
		second := streamHandle{credentialID: "c", agentKind: "waf", hostname: "h", agentName: "a", peerIP: "ip"}
		change(&second)
		if first.pushKey() == second.pushKey() {
			t.Errorf("%s: taken for one agent", what)
		}
		first.bound, second.bound = true, true
		if first.pushKey() != second.pushKey() {
			t.Errorf("%s: an enrolled credential taken for two agents", what)
		}
	}
}

// Where replicas share an agent row, what the newest connection reported is shown.
func TestNewestStreamOfARowWins(t *testing.T) {
	s := NewServer(nil, nil, NewDecisionBroker())
	start := time.Now()
	// Registered newest first, so that the order of the registry does not decide.
	for i := range 8 {
		age := time.Duration(i) * time.Minute
		h := &streamHandle{projectID: e2eProject, credentialID: "c", agentID: wafIDA, agentKind: "waf",
			agentName: "edge", hostname: strconv.Itoa(i), connectedAt: start.Add(-age),
			bundleStates: map[string]HostBundleApplyStatus{"waf_config": {DesiredGeneration: int64(8 - i)}}}
		s.registerStream(h)
		s.setAgentComponentStatus(h, map[string]AgentComponentInfo{"ja4": {Exists: true, SizeBytes: int64(8 - i)}})
	}
	if got := s.AgentBundleStatus(wafIDA, e2eProject)["waf_config"].DesiredGeneration; got != 8 {
		t.Errorf("apply state of generation %d, want the newest", got)
	}
	if got := s.GetAgentComponentStatus()["ja4"].SizeBytes; got != 8 {
		t.Errorf("component of size %d, want the newest", got)
	}
	if got := s.GetAgentComponentStatusPerAgent()[0].Components["ja4"].SizeBytes; got != 8 {
		t.Errorf("first report of size %d, want the newest", got)
	}
}

// Replicas that share a name are still told apart by where they run.
func TestReplicasWithOneNameAllGetPushes(t *testing.T) {
	f := newSharedFleet()
	log := &sentLog{}
	h := &streamHandle{projectID: e2eProject, credentialID: sharedCred, agentName: "edge-a", hostname: "edge-a", peerIP: "another", agentKind: "waf", agentID: wafIDA, send: log.send}
	f.handles["waf-a-replica"], f.logs["waf-a-replica"] = h, log
	f.s.registerStream(h)
	f.reaches(t, func() { f.s.PushBundleToProject(e2eProject) }, "waf-a", "waf-a-replica", "waf-b")
}

// A stream that does not take a message holds up no other, and one told to end gets none.
func TestOneStreamHoldsUpNoOther(t *testing.T) {
	for name, push := range map[string]func(*Server){
		"waf bundle":  func(s *Server) { s.PushBundleToProject(e2eProject) },
		"broadcast":   func(s *Server) { s.BroadcastFetchSecurityData(nil, false) },
		"cache purge": func(s *Server) { s.DeliverCachePurges(e2eProject, edgeTestApp) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newSharedFleet()
			f.s.pushSendTimeout = 5 * time.Second
			release := make(chan struct{})
			f.handles["waf-a"].send = func(*agentv1.ServerMessage) error { <-release; return nil }
			done := make(chan struct{})
			go func() { push(f.s); close(done) }()
			waitUntil(t, "the other WAF agent", func() bool {
				f.logs["waf-b"].mu.Lock()
				defer f.logs["waf-b"].mu.Unlock()
				return len(f.logs["waf-b"].msgs) > 0
			})
			close(release)
			<-done
		})
	}
	f := newSharedFleet()
	f.handles["waf-a"].open = func() bool { return false }
	f.reaches(t, func() { f.s.BroadcastFetchSecurityData(nil, false) }, "host-a", "host-b", "waf-b")
}

// A certificate key answers the stream that asked for it, whichever connected last.
func TestCertificateDeliveryFollowsTheStreamThatAsked(t *testing.T) {
	f := newCertFixture(t)
	s := NewServer(nil, nil, NewDecisionBroker())
	s.certs, s.audit, s.clock, s.KeyCrypto = f.s.certs, f.s.audit, f.s.clock, f.s.KeyCrypto
	f.s = s
	var older, newer sentLog
	first, second := handleOf(true, &older), handleOf(true, &newer)
	s.registerStream(first)
	s.registerStream(second)
	defer s.unregisterStream(second)
	defer s.unregisterStream(first)
	defer first.stopDeliveries()
	f.handleStatus(t, first, missingStatus())
	waitUntil(t, "the install", func() bool { return len(older.installs()) == 1 })
	if n := len(newer.installs()); n != 0 {
		t.Fatalf("%d installs on the stream that did not ask", n)
	}
}

// Whatever takes away the right to connect closes every stream of the credential, not only the
// last one.
func TestEveryStreamOfACredentialIsClosed(t *testing.T) {
	for name, remove := range map[string]func(*Server, *credTable){
		"credential revoked": func(s *Server, _ *credTable) { s.DisconnectCredential(sharedCred) },
		"project removed":    func(s *Server, _ *credTable) { s.DisconnectProject("proj-1") },
		"host revoked":       func(s *Server, _ *credTable) { s.DisconnectHost("proj-1", "host-1", nil) },
		"credential row gone, found by the re-check": func(_ *Server, c *credTable) { c.remove("fp") },
	} {
		t.Run(name, func(t *testing.T) {
			creds := &credTable{byFP: map[string]*repository.MTLSCredential{"fp": {ID: sharedCred, ProjectID: "proj-1"}}}
			s := newRevokeTestServer(creds)
			s.credentialRecheck = 20 * time.Millisecond
			s.helloValidator = func(context.Context, string, *agentv1.Hello) (string, string, string, error) {
				return "waf", "", "host-1", nil
			}
			var done []<-chan error
			for _, agent := range []string{"edge-a", "edge-b"} {
				f := newFakeStream(authedCtx("proj-1", sharedCred, "fp"))
				defer f.cancel()
				done = append(done, runStream(s, f))
				f.in <- hello(agent)
				waitUntil(t, "welcome", f.welcomed)
			}
			remove(s, creds)
			for i, d := range done {
				if err := waitErr(t, d); status.Code(err) != codes.Unauthenticated && status.Code(err) != codes.PermissionDenied {
					t.Errorf("stream %d ended with %v", i, err)
				}
			}
		})
	}
}
