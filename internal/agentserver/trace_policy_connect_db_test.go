package agentserver

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

// policyHost is a host agent as far as trace policies go: the set is held in memory, a
// snapshot replaces it, and every bundle is acked.
type policyHost struct {
	mu        sync.Mutex
	held      []string // "name:action", sorted
	snapshots int
	refuse    int // snapshots still to refuse
	reason    string
}

func (h *policyHost) connect(t *testing.T, client agentv1.AgentControlClient) context.CancelFunc {
	t.Helper()
	st, cancel := openHello(t, client, e2eHostAgent)
	go func() {
		for {
			msg, err := st.Recv()
			if err != nil {
				return
			}
			b := msg.GetBundle()
			var keys struct {
				State    json.RawMessage `json:"ebpf_state"`
				Policies []struct {
					Name   string `json:"name"`
					Action string `json:"action"`
				} `json:"trace_policies"`
			}
			if b == nil || json.Unmarshal(b.GetBundleJson(), &keys) != nil || keys.Policies == nil && keys.State == nil {
				continue
			}
			ack := &agentv1.CommandAck{CommandId: b.GetCommandId(), Ok: true}
			if keys.Policies != nil {
				h.mu.Lock()
				h.snapshots++
				if h.refuse > 0 {
					h.refuse--
					ack.Ok, ack.Error = false, h.reason
				} else {
					h.held = []string{}
					for _, p := range keys.Policies {
						h.held = append(h.held, p.Name+":"+p.Action)
					}
					slices.Sort(h.held)
				}
				h.mu.Unlock()
			}
			_ = st.Send(&agentv1.AgentMessage{Kind: &agentv1.AgentMessage_Ack{Ack: ack}})
		}
	}()
	return cancel
}

func (h *policyHost) state() (held string, snapshots int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.held, " "), h.snapshots
}

func waitHolds(t *testing.T, h *policyHost, want string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		held, snapshots := h.state()
		if held == want && snapshots > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent holds [%s] after %d snapshots, want [%s]", held, snapshots, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// quiet fails if the host is still being sent snapshots. Call it with a short restore delay.
func (h *policyHost) quiet(t *testing.T) {
	t.Helper()
	time.Sleep(300 * time.Millisecond)
	_, before := h.state()
	time.Sleep(500 * time.Millisecond)
	if _, after := h.state(); after != before {
		t.Errorf("sent %d more snapshots, want none", after-before)
	}
}

// A host agent is sent its current trace policy set on every connect: one that only lost its
// stream still holds the set of before.
func TestDBTracePoliciesSentOnEveryConnect(t *testing.T) {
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
		VALUES($1,$2,$3,'host') RETURNING id::text`, user, project, e2eHostAgent).Scan(&agentID); err != nil {
		t.Fatal(err)
	}
	row := func(name, action string) *repository.TracePolicyRow {
		return &repository.TracePolicyRow{AgentID: agentID, Name: name, Enabled: true, Action: action,
			EventTypes: []string{"execve"}, MinSeverity: "low", MatchComm: "nc", MatchCommMode: "exact"}
	}
	ids := map[string]int{}
	create := func(name string) {
		_, id, err := repo.EBPF.CreateTracePolicy(ctx, row(name, "alert"))
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	remove := func(names ...string) {
		for _, name := range names {
			if err := repo.EBPF.DeleteTracePolicyByPolicyID(ctx, agentID, ids[name]); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Restored after the server below has stopped.
	retryDelay := tracePushRetryDelay
	tracePushRetryDelay = time.Millisecond
	t.Cleanup(func() { tracePushRetryDelay = retryDelay })
	env := newE2EEnv(t)
	env.s.Repo.EBPF = repo.EBPF
	env.s.traceRestoreDelay = 50 * time.Millisecond
	var unreadable, reads atomic.Int32
	env.s.tracePush.pushFn = func(agentID, projectID string) bool {
		reads.Add(1)
		if unreadable.Add(-1) >= 0 {
			return false
		}
		return env.s.pushTracePoliciesOnce(agentID, projectID)
	}
	env.creds.byFP[env.pki.clientFP].ProjectID = project
	env.s.helloValidator = func(context.Context, string, *agentv1.Hello) (string, string, string, error) {
		return "host", agentID, "", nil
	}
	client := env.dial(t, &env.pki.clientCert)
	offline := func(cancel context.CancelFunc) {
		cancel()
		waitUntil(t, "agent offline", func() bool {
			return len(env.s.streamsWhere(func(*streamHandle) bool { return true })) == 0
		})
	}
	tracked := func() (HostBundleApplyStatus, bool) {
		state, ok := env.s.AgentBundleStatus(agentID, project)["trace_policies"]
		return state, ok
	}

	create("a")
	create("b")
	create("c")
	agent := &policyHost{}
	cancel := agent.connect(t, client)
	waitHolds(t, agent, "a:alert b:alert c:alert")
	agent.quiet(t)

	// Edited, deleted and added while offline: the count stays three.
	offline(cancel)
	edited := row("a", "monitor")
	id := ids["a"]
	edited.PolicyID = &id
	if _, err := repo.EBPF.UpsertTracePolicy(ctx, edited); err != nil {
		t.Fatal(err)
	}
	remove("b")
	create("d")
	cancel = agent.connect(t, client)
	waitHolds(t, agent, "a:monitor c:alert d:alert")

	// The empty set is sent again too until the host has it: the deleted policies act until then.
	offline(cancel)
	remove("a", "c", "d")
	agent.mu.Lock()
	agent.refuse, agent.reason = 1, "busy"
	agent.mu.Unlock()
	cancel = agent.connect(t, client)
	waitHolds(t, agent, "")
	waitUntil(t, "empty set applied", func() bool { state, ok := tracked(); return ok && state.Status == "applied" })

	// A host whose tracing did not start refuses the empty set: nothing to report there, and
	// nothing to send again.
	offline(cancel)
	untraced := &policyHost{refuse: 100, reason: noTracing}
	cancel = untraced.connect(t, client)
	waitUntil(t, "nothing shown", func() bool {
		_, n := untraced.state()
		_, ok := tracked()
		return n > 0 && !ok
	})
	untraced.quiet(t)

	// Nor is the refusal of a set that has policies, as long as nobody changed them. A change the
	// host refuses is a failed one.
	offline(cancel)
	create("e")
	untraced = &policyHost{refuse: 100, reason: noTracing}
	cancel = untraced.connect(t, client)
	waitUntil(t, "nothing shown", func() bool {
		_, n := untraced.state()
		_, ok := tracked()
		return n > 0 && !ok
	})
	env.s.PushTracePoliciesViaGRPC(agentID, project)
	waitUntil(t, "failed change", func() bool { state, ok := tracked(); return ok && state.Status == "failed" })

	// A set refused for another reason is sent again until the agent acks it. With tracing on
	// again the host gets the set.
	offline(cancel)
	agent = &policyHost{refuse: 1, reason: "busy"}
	cancel = agent.connect(t, client)
	defer cancel()
	waitHolds(t, agent, "e:alert")
	waitUntil(t, "applied", func() bool { state, ok := tracked(); return ok && state.Status == "applied" })
	if _, n := agent.state(); n < 2 {
		t.Errorf("snapshots = %d, want a second one after the refusal", n)
	}

	// A newer stream takes the pushes; when it closes, the older one is sent what it missed.
	newer := &policyHost{}
	closeNewer := newer.connect(t, client)
	waitHolds(t, newer, "e:alert")
	create("f")
	env.s.PushTracePoliciesViaGRPC(agentID, project)
	waitHolds(t, newer, "e:alert f:alert")
	// Also when the rows cannot be read for longer than one push retries.
	unreadable.Store(20)
	closeNewer()
	waitHolds(t, agent, "e:alert f:alert")

	offline(cancel)
	create("g")
	unreadable.Store(20)
	cancel = agent.connect(t, client)
	waitHolds(t, agent, "e:alert f:alert g:alert")
	agent.quiet(t)

	// Nothing is read for a host that is gone.
	offline(cancel)
	unreadable.Store(1 << 20)
	reads.Store(0)
	cancel = agent.connect(t, client)
	waitUntil(t, "a second round of reads", func() bool { return reads.Load() > int32(1+tracePushRetries) })
	offline(cancel)
	time.Sleep(200 * time.Millisecond)
	before := reads.Load()
	time.Sleep(time.Second)
	if after := reads.Load(); after != before {
		t.Errorf("read %d more times after the stream closed", after-before)
	}
}
