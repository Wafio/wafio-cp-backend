package agentserver

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"slices"
	"testing"

	"github.com/wafio/wafio-cp-backend/internal/domain"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// nameDB is a tlsDB with short forms for hosts, rows and Hellos.
type nameDB struct {
	*tlsDB
	ctx context.Context
}

func (f *nameDB) host(name string) (id, key string) {
	f.t.Helper()
	h, key, err := f.repo.Host.Create(f.ctx, f.user, f.project, name, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return h.ID, key
}

// row adds an agent row past every check; hostID "" is an agent without a host.
func (f *nameDB) row(hostID, kind, name string) (id string) {
	f.t.Helper()
	if err := f.repo.DB.QueryRow(f.ctx, `INSERT INTO agents(user_id,project_id,host_id,name,kind,last_seen)
		VALUES($1,$2,NULLIF($3,'')::uuid,$4,$5,NOW() + interval '1 minute') RETURNING id::text`,
		f.user, f.project, hostID, name, kind).Scan(&id); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func (f *nameDB) auth(cert *x509.Certificate) context.Context {
	f.t.Helper()
	ctx, err := f.s.authenticate(peerCtx(cert))
	if err != nil {
		f.t.Fatal(err)
	}
	return ctx
}

// hello returns the agent row the Hello was accepted for; a WAF agent's is the one its name finds.
func (f *nameDB) hello(ctx context.Context, kind, name, key string) (string, error) {
	f.t.Helper()
	got, id, _, err := f.s.validateHello(ctx, f.project, &agentv1.Hello{AgentName: name, AgentKind: kind, HostKey: key, Hostname: "machine"})
	if err != nil {
		return "", err
	}
	if got != kind {
		f.t.Fatalf("%s is taken for a %s agent, want %s", name, got, kind)
	}
	if kind == "waf" {
		id = f.s.resolveAgentID(f.project, name)
	}
	return id, nil
}

func (f *nameDB) wantHello(what string, ctx context.Context, kind, name, key, want string) string {
	f.t.Helper()
	id, err := f.hello(ctx, kind, name, key)
	if err != nil || id == "" || (want != "" && id != want) {
		f.t.Fatalf("%s: agent %q, %v; want %q", what, id, err, want)
	}
	return id
}

func (f *nameDB) wantRefused(what string, ctx context.Context, kind, name, key string) {
	f.t.Helper()
	if id, err := f.hello(ctx, kind, name, key); status.Code(err) != codes.PermissionDenied {
		f.t.Fatalf("%s: agent %q, %v; want PermissionDenied", what, id, err)
	}
}

// wantBundle checks that the bundle of the WAF agent of that name carries exactly these apps.
func (f *nameDB) wantBundle(what, name string, apps ...string) {
	f.t.Helper()
	raw, _, err := f.s.BundleLoader.LoadBundle(f.ctx, f.project, name)
	if err != nil {
		f.t.Fatal(err)
	}
	var b struct {
		Apps []struct {
			AppID string `json:"app_id"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		f.t.Fatal(err)
	}
	var got []string
	for _, a := range b.Apps {
		got = append(got, a.AppID)
	}
	slices.Sort(got)
	slices.Sort(apps)
	if !slices.Equal(got, apps) {
		f.t.Fatalf("%s: the bundle has the apps %v, want %v", what, got, apps)
	}
}

func (f *nameDB) count(name string) (n int) {
	f.t.Helper()
	if err := f.repo.DB.QueryRow(f.ctx, `SELECT count(*) FROM agents WHERE project_id = $1 AND name = $2 AND deleted_at IS NULL`,
		f.project, name).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// A project that has a second row of an agent name: every agent finds its own row, or is refused
// where the rows cannot be told apart.
func TestDBAgentsFindTheirRowBesideAnotherOfTheName(t *testing.T) {
	f := &nameDB{newTLSDB(t), context.Background()}
	hostA, keyA := f.host("own-a")
	hostB, keyB := f.host("own-b")
	wide := f.auth(f.projectWideCredential())

	// A WAF agent on a project credential.
	waf := f.wantHello("WAF agent", wide, "waf", "wide@waf", "", "")
	app := f.app(waf)
	f.row(hostB, "host", "wide@waf")
	f.s.ForgetAgent(waf) // as after a restart of the control plane
	for range 4 {
		f.wantHello("WAF agent beside a host agent of its name", wide, "waf", "wide@waf", "", waf)
		f.wantBundle("WAF agent beside a host agent of its name", "wide@waf", app)
		f.s.touchAgentLastSeen(f.project, "wide@waf")
	}

	// A host agent on a project credential with its host key.
	host := f.wantHello("host agent", wide, "host", "wide@ebpf", keyA, "")
	f.row(hostB, "host", "wide@ebpf")
	f.wantHello("host agent beside another of its name", wide, "host", "wide@ebpf", keyA, host)

	// A WAF agent that is new does not become the host agent of its name.
	f.wantRefused("new WAF agent under the name of a host agent", wide, "waf", "wide@ebpf", "")

	// Enrolled agents.
	hostCtx := f.auth(enrollTestCredential(t, f.repo, f.project, hostA, keyA, "host", "bound@ebpf"))
	wafCtx := f.auth(enrollTestCredential(t, f.repo, f.project, hostA, keyA, "waf", "bound@waf"))
	host = f.wantHello("enrolled host agent", hostCtx, "host", "bound@ebpf", "", "")
	waf = f.wantHello("enrolled WAF agent", wafCtx, "waf", "bound@waf", "", "")
	app = f.app(waf)
	f.row(hostB, "host", "bound@ebpf")
	f.row(hostB, "host", "bound@waf")
	f.s.ForgetAgent(waf)
	f.wantHello("enrolled host agent beside another of its name", hostCtx, "host", "bound@ebpf", "", host)
	f.wantHello("enrolled WAF agent beside a host agent of its name", wafCtx, "waf", "bound@waf", "", waf)
	f.wantBundle("enrolled WAF agent beside a host agent of its name", "bound@waf", app)

	// Two WAF agents of one name cannot be told apart: refused until one is deleted.
	second := f.row("", "waf", "bound@waf")
	f.wantRefused("enrolled WAF agent beside another WAF agent of its name", wafCtx, "waf", "bound@waf", "")
	if err := f.repo.EBPF.DeleteAgent(f.ctx, f.project, second); err != nil {
		t.Fatal(err)
	}
	f.s.ForgetAgent(second)
	f.wantHello("enrolled WAF agent after the other is deleted", wafCtx, "waf", "bound@waf", "", waf)
	f.wantBundle("enrolled WAF agent after the other is deleted", "bound@waf", app)

	// Without a row of its own the enrolled agent does not take one from another host.
	lateCtx := f.auth(enrollTestCredential(t, f.repo, f.project, hostB, keyB, "host", "late@ebpf"))
	f.row(hostA, "host", "late@ebpf")
	f.wantRefused("enrolled agent without a row", lateCtx, "host", "late@ebpf", "")
}

// An enrolled name belongs to its agent, also before that has connected: a project credential
// registers no second agent of it and does not move it to another host.
func TestDBProjectCredentialLeavesAnEnrolledName(t *testing.T) {
	f := &nameDB{newTLSDB(t), context.Background()}
	hostA, keyA := f.host("keep-a")
	_, keyB := f.host("keep-b")
	wide := f.auth(f.projectWideCredential())
	bound := f.auth(enrollTestCredential(t, f.repo, f.project, hostA, keyA, "waf", "keep@waf"))

	f.wantRefused("enrolled name, no key", wide, "waf", "keep@waf", "")
	f.wantRefused("enrolled name, key of another host", wide, "waf", "keep@waf", keyB)
	if n := f.count("keep@waf"); n != 0 {
		t.Fatalf("%d agents registered under an enrolled name", n)
	}
	id := f.wantHello("the enrolled agent", bound, "waf", "keep@waf", "", "")
	if err := f.repo.EBPF.SetAgentHostID(f.ctx, f.project, id, mustVerify(t, f, keyB)); err != nil {
		t.Fatal(err)
	}
	if got := f.repo.EBPF.GetAgentHostID(f.ctx, id); got != hostA {
		t.Fatalf("the enrolled agent moved to host %s", got)
	}
	// An agent that is not enrolled follows its host key to a new host.
	moving := f.wantHello("agent of host A", wide, "waf", "moving@waf", keyA, "")
	f.wantHello("the same agent on host B", wide, "waf", "moving@waf", keyB, moving)
	hostB := mustVerify(t, f, keyB)
	waitUntil(t, "the agent on host B", func() bool { return f.repo.EBPF.GetAgentHostID(f.ctx, moving) == hostB })
}

func mustVerify(t *testing.T, f *nameDB, key string) string {
	t.Helper()
	h, err := f.repo.Host.VerifyKey(f.ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	return h.ID
}

// Streams of one new agent that open at the same moment share one row.
func TestDBNewAgentNameIsRegisteredOnce(t *testing.T) {
	f := &nameDB{newTLSDB(t), context.Background()}
	_, key := f.host("once")
	wide := f.auth(f.projectWideCredential())
	const n = 8
	errs := make(chan error, n)
	for i := range n {
		k := ""
		if i%2 == 0 {
			k = key
		}
		go func() {
			_, _, _, err := f.s.validateHello(wide, f.project, &agentv1.Hello{AgentName: "once@waf", AgentKind: "waf", HostKey: k, Hostname: "once"})
			errs <- err
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if got := f.count("once@waf"); got != 1 {
		t.Fatalf("%d rows for one agent", got)
	}
}

// The agents of a host keep their rows through a new enrollment and a key rotation, and a server
// that replaces the host gets their names.
func TestDBAgentRowsThroughTheLifeOfAHost(t *testing.T) {
	f := &nameDB{newTLSDB(t), context.Background()}
	host, key := f.host("life")
	enroll := func(hostID, key, kind, name string) context.Context {
		t.Helper()
		return f.auth(enrollTestCredential(t, f.repo, f.project, hostID, key, kind, name))
	}

	// Host agent and WAF agent on one host, the host agent also over HTTP.
	hostCtx, wafCtx := enroll(host, key, "host", "life@ebpf"), enroll(host, key, "waf", "life@waf")
	hostAgent := f.wantHello("host agent", hostCtx, "host", "life@ebpf", key, "")
	wafAgent := f.wantHello("WAF agent", wafCtx, "waf", "life@waf", key, "")
	app := f.app(wafAgent)
	if id, err := f.repo.EBPF.HostAgentForHostKey(f.ctx, host, f.user, f.project, "life@ebpf"); err != nil || id != hostAgent {
		t.Fatalf("telemetry over HTTP: agent %q, %v; want %q", id, err, hostAgent)
	}

	// Rotation: both keys inside the overlap, the new one alone after it.
	key2, _, err := f.repo.Host.RotateKey(f.ctx, f.project, host)
	if err != nil {
		t.Fatal(err)
	}
	f.wantHello("old key inside the overlap", hostCtx, "host", "life@ebpf", key, hostAgent)
	f.wantHello("new key inside the overlap", wafCtx, "waf", "life@waf", key2, wafAgent)
	f.exec(`UPDATE hosts SET prev_host_key_expires_at = NOW() - interval '1 second' WHERE id = $1`, host)
	f.wantRefused("old key after the overlap", hostCtx, "host", "life@ebpf", key)
	f.wantHello("no key after the overlap", hostCtx, "host", "life@ebpf", "", hostAgent)
	f.wantHello("new key after the overlap", hostCtx, "host", "life@ebpf", key2, hostAgent)

	// The same agents enroll again, each with a new key pair.
	hostCtx, wafCtx = enroll(host, key2, "host", "life@ebpf"), enroll(host, key2, "waf", "life@waf")
	f.wantHello("host agent enrolled again", hostCtx, "host", "life@ebpf", key2, hostAgent)
	f.wantHello("WAF agent enrolled again", wafCtx, "waf", "life@waf", key2, wafAgent)
	f.wantBundle("WAF agent enrolled again", "life@waf", app)

	// The server is replaced, first after a revoke, then after a delete of the old host.
	for _, remove := range []string{"revoke", "delete"} {
		next, nextKey := f.host("life after " + remove)
		if _, err := f.repo.EBPF.HostAgentForHostKey(f.ctx, next, f.user, f.project, "life@ebpf"); err == nil {
			t.Fatalf("%s: the name of the old host is free before", remove)
		}
		if remove == "revoke" {
			_, err = f.repo.Host.RevokeWithCredentials(f.ctx, f.project, host, nil)
		} else {
			_, err = f.repo.Host.DeleteWithCredentials(f.ctx, f.project, host, nil)
		}
		if err != nil {
			t.Fatal(err)
		}
		f.s.ForgetAgent(wafAgent)
		hostCtx, wafCtx = enroll(next, nextKey, "host", "life@ebpf"), enroll(next, nextKey, "waf", "life@waf")
		newHostAgent := f.wantHello(remove+": host agent of the new server", hostCtx, "host", "life@ebpf", "", "")
		newWAFAgent := f.wantHello(remove+": WAF agent of the new server", wafCtx, "waf", "life@waf", "", "")
		if newHostAgent == hostAgent || newWAFAgent == wafAgent {
			t.Fatalf("%s: the new server speaks for an agent of the old host", remove)
		}
		app = f.app(newWAFAgent)
		f.s.touchAgentLastSeen(f.project, "life@waf")
		f.wantBundle(remove+": WAF agent of the new server", "life@waf", app)
		host, hostAgent, wafAgent = next, newHostAgent, newWAFAgent
	}
}

// Agents of v2.3 on a project credential: they reconnect with or without their host key, and a
// server that replaces a revoked host keeps the agent, its applications included.
func TestDBProjectCredentialAgentsReconnect(t *testing.T) {
	f := &nameDB{newTLSDB(t), context.Background()}
	host, key := f.host("machine")
	wide := f.auth(f.projectWideCredential())
	waf := f.wantHello("WAF agent", wide, "waf", "old@waf", key, "")
	app := f.app(waf)
	hostAgent := f.wantHello("host agent", wide, "host", "old@ebpf", key, "")
	f.wantHello("WAF agent again", wide, "waf", "old@waf", key, waf)
	f.wantHello("WAF agent without its key", wide, "waf", "old@waf", "", waf)
	f.wantHello("host agent without its key", wide, "host", "old@ebpf", "", hostAgent)

	if _, err := f.repo.Host.RevokeWithCredentials(f.ctx, f.project, host, nil); err != nil {
		t.Fatal(err)
	}
	next, nextKey := f.host("machine-2")
	f.wantHello("WAF agent of the new server", wide, "waf", "old@waf", nextKey, waf)
	waitUntil(t, "the agent on the new host", func() bool { return f.repo.EBPF.GetAgentHostID(f.ctx, waf) == next })
	f.wantBundle("WAF agent of the new server", "old@waf", app)

	if _, err := f.repo.EBPF.RegisterAgentKind(f.ctx, f.user, f.project, "old@waf", "", domain.AgentKindWAF); err == nil {
		t.Fatal("a second agent of the name was registered")
	}
}
