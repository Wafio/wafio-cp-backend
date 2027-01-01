package agentserver

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// newHostTestServer returns a server whose Hello binds agent "<name>" to the
// host the hosts map names for it, and whose host re-check reads revoked.
func newHostTestServer(creds *credTable, hosts map[string]string, revoked *atomic.Bool) *Server {
	s := newRevokeTestServer(creds)
	s.helloValidator = func(_ context.Context, _ string, h *agentv1.Hello) (string, string, string, error) {
		return "waf", "", hosts[h.GetAgentName()], nil
	}
	s.hostRevokedLookup = func(_ context.Context, _, hostID string) (bool, error) {
		return hostID == "host-1" && revoked.Load(), nil
	}
	return s
}

// Revoking a host used to only mark the row; its agents stayed
// connected and kept receiving desired state. DisconnectHost now ends every
// stream bound to the host -- and only those -- with PermissionDenied.
func TestDisconnectHostClosesOnlyThatHostsStreams(t *testing.T) {
	creds := &credTable{byFP: map[string]*repository.MTLSCredential{"fp-a": {ID: "cred-a", ProjectID: "proj-1"}}}
	var revoked atomic.Bool
	s := newHostTestServer(creds, map[string]string{"a1": "host-1", "a2": "host-1", "b1": "host-2"}, &revoked)

	streams := map[string]*fakeStream{}
	done := map[string]<-chan error{}
	for _, name := range []string{"a1", "a2", "b1"} {
		f := newFakeStream(authedCtx("proj-1", "cred-a", "fp-a"))
		streams[name], done[name] = f, runStream(s, f)
		f.in <- hello(name)
		waitUntil(t, "welcome", f.welcomed)
	}
	if n := s.DisconnectHost("proj-2", "host-1", nil); n != 0 {
		t.Fatalf("another project's revoke closed %d streams", n)
	}
	revoked.Store(true)
	if n := s.DisconnectHost("proj-1", "host-1", nil); n != 2 {
		t.Fatalf("DisconnectHost closed %d streams, want 2", n)
	}
	for _, name := range []string{"a1", "a2"} {
		if err := waitErr(t, done[name]); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("%s ended with %v, want PermissionDenied", name, err)
		}
	}
	streams["b1"].in <- heartbeat()
	select {
	case err := <-done["b1"]:
		t.Fatalf("other host's stream ended: %v", err)
	case <-time.After(50 * time.Millisecond):
	}

	// The reconnect of a revoked host's agent gets no Welcome.
	again := newFakeStream(authedCtx("proj-1", "cred-a", "fp-a"))
	againDone := runStream(s, again)
	again.in <- hello("a1")
	if err := waitErr(t, againDone); status.Code(err) != codes.PermissionDenied || again.welcomed() {
		t.Fatalf("reconnect of a revoked host's agent: %v (welcomed %v), want PermissionDenied before Welcome", err, again.welcomed())
	}
	streams["b1"].cancel()
	_ = waitErr(t, done["b1"])
}

// A revoke that bypasses the endpoint (manual SQL, or a revoke while the
// control plane restarted) is caught by the periodic re-check.
func TestPeriodicHostRecheckClosesRevokedHostStream(t *testing.T) {
	creds := &credTable{byFP: map[string]*repository.MTLSCredential{"fp-a": {ID: "cred-a", ProjectID: "proj-1"}}}
	var revoked atomic.Bool
	s := newHostTestServer(creds, map[string]string{"a1": "host-1"}, &revoked)
	s.credentialRecheck = 20 * time.Millisecond
	f := newFakeStream(authedCtx("proj-1", "cred-a", "fp-a"))
	done := runStream(s, f)
	f.in <- hello("a1")
	waitUntil(t, "welcome", f.welcomed)
	revoked.Store(true)
	if err := waitErr(t, done); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("stream ended with %v, want PermissionDenied", err)
	}
}

// A stream whose agent had no host at Hello picks one up at the periodic
// re-check. A link by hostname only groups it; once the agent is bound the
// stream is re-checked against the host and reachable by DisconnectHost.
func TestPeriodicRecheckResolvesLateHostLink(t *testing.T) {
	creds := &credTable{byFP: map[string]*repository.MTLSCredential{"fp-a": {ID: "cred-a", ProjectID: "proj-1"}}}
	var revoked atomic.Bool
	s := newHostTestServer(creds, nil, &revoked)
	s.credentialRecheck = 10 * time.Millisecond
	var linked, bound atomic.Bool
	s.agentHostLookup = func(agentID string) (string, bool) {
		if agentID == "agent-1" && linked.Load() {
			return "host-1", bound.Load()
		}
		return "", false
	}
	f := newFakeStream(authedCtx("proj-1", "cred-a", "fp-a"))
	live, untrack := s.trackLive("cred-a", "proj-1")
	defer untrack()
	rx := s.newStreamReceiver(f, live, "fp-a", "cred-a", "proj-1")
	defer rx.close()
	rx.agentID = "agent-1"
	handle := &streamHandle{agentKind: "host", projectID: "proj-1", ebpfAgentID: "agent-1"}
	rx.handle = handle
	done := make(chan error, 1)
	go func() { _, err := rx.recv(); done <- err }()

	linked.Store(true)
	revoked.Store(true)
	waitUntil(t, "handle host", func() bool { return handle.currentHostID() == "host-1" })
	select {
	case err := <-done:
		t.Fatalf("a link by hostname ended the stream: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	revoked.Store(false)
	bound.Store(true)
	waitUntil(t, "host bound", func() bool {
		s.liveMu.Lock()
		defer s.liveMu.Unlock()
		return live.hostID == "host-1"
	})
	revoked.Store(true)
	if err := waitErr(t, done); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("stream ended with %v, want PermissionDenied", err)
	}
	f.cancel()
}

// DisconnectHost also matches by agent id: an agent bound to the host after its
// Hello carries no host id on its stream.
func TestDisconnectHostMatchesAgentIDs(t *testing.T) {
	s := &Server{}
	a, untrackA := s.trackLive("cred", "proj-1")
	defer untrackA()
	b, untrackB := s.trackLive("cred", "proj-1")
	defer untrackB()
	s.bindLive(a, "", "agent-x")
	s.bindLive(b, "", "agent-y")
	if n := s.DisconnectHost("proj-1", "host-1", []string{"agent-x"}); n != 1 {
		t.Fatalf("closed %d streams, want 1", n)
	}
	if !a.hostRevokedNow() || b.hostRevokedNow() {
		t.Fatal("wrong stream signalled")
	}
	var nilServer *Server
	if nilServer.DisconnectHost("proj-1", "host-1", nil) != 0 {
		t.Fatal("nil server")
	}
}

// A key holds and opens a bounded number of streams, and idle keys are forgotten.
func TestStreamsAreBounded(t *testing.T) {
	s := &Server{}
	now := time.Now()
	for i := range 3 {
		if _, ok := s.admit("busy", "", 10, 3, now); !ok {
			t.Fatalf("connect %d refused", i)
		}
	}
	if _, ok := s.admit("busy", "", 10, 3, now.Add(30*time.Second)); ok {
		t.Fatal("connects are not bounded")
	}
	_, other := s.admit("other", "", 10, 3, now)
	if _, later := s.admit("busy", "", 10, 3, now.Add(time.Minute)); !other || !later {
		t.Fatal("another key or a later minute refused")
	}

	var leave func()
	for range 2 {
		leave, _ = s.admit("held", "", 2, 100, now)
	}
	if _, ok := s.admit("held", "", 2, 100, now); ok {
		t.Fatal("open streams are not bounded")
	}
	leave()
	if _, ok := s.admit("held", "", 2, 100, now); !ok {
		t.Fatal("a stream that ended still counts")
	}

	for i := range 5000 {
		at := now.Add(time.Duration(i/1000) * 2 * time.Minute)
		if leave, ok := s.admit(fmt.Sprint(i), "", 1, 1, at); ok {
			leave()
		}
	}
	if n := len(s.connects); n > 3000 {
		t.Fatalf("%d keys kept", n)
	}
}

// Agents sharing a credential are told apart by host, name and address.
func TestAgentStreamKey(t *testing.T) {
	from := func(ip string) context.Context {
		return peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{IP: net.ParseIP(ip), Port: 1}})
	}
	hello := func(host, name string) *agentv1.Hello { return &agentv1.Hello{Hostname: host, AgentName: name} }
	a := agentStreamKey(from("10.0.0.1"), "c", hello("web", "waf"))
	if a != agentStreamKey(from("10.0.0.1"), "c", hello("web", "waf")) {
		t.Fatal("one agent has two keys")
	}
	for _, b := range []string{
		agentStreamKey(from("10.0.0.2"), "c", hello("web", "waf")),
		agentStreamKey(from("10.0.0.1"), "c", hello("db", "waf")),
		agentStreamKey(from("10.0.0.1"), "c", hello("web", "host")),
		agentStreamKey(from("10.0.0.1"), "d", hello("web", "waf")),
	} {
		if a == b {
			t.Fatal("two agents share a key")
		}
	}
}
