package agentserver

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/internal/keyauth"
)

func (f *nameDB) wantHost(what, agentID, host string, wantBound bool) {
	f.t.Helper()
	got, bound, ok := f.s.agentHost(f.ctx, agentID)
	if !ok || got != host || bound != wantBound {
		f.t.Fatalf("%s: host %q, bound %v, read %v; want %q, bound %v", what, got, bound, ok, host, wantBound)
	}
}

func (f *nameDB) remove(how, hostID string) error {
	var err error
	if how == "revoke" {
		_, err = f.repo.Host.RevokeWithCredentials(f.ctx, f.project, hostID, nil)
	} else {
		_, err = f.repo.Host.DeleteWithCredentials(f.ctx, f.project, hostID, nil)
	}
	return err
}

func isShared(err error, name string) bool {
	e, ok := errors.AsType[*repository.HostAgentNameSharedError](err)
	return ok && e.Name == name
}

func (f *nameDB) enrollment(host, key, name string) error {
	_, err := f.repo.HostEnroll.IssueHostCredential(f.ctx, domain.HostEnrollIssue{
		ProjectID: f.project, HostID: host, AgentKind: "waf", AgentName: name, KeyLookup: keyauth.LookupID(key),
		Sign: func() (string, time.Time, error) { return "", time.Time{}, errSigned },
	})
	return err
}

// errSigned: the enrollment passed every check up to the signature.
var errSigned = errors.New("signed")

// Two servers of one hostname: revoking or deleting the host ends the agents that came with its key
// or an enrolled certificate, and leaves the others with their applications.
func TestDBHostRemovalEndsOnlyBoundAgents(t *testing.T) {
	for _, how := range []string{"revoke", "delete"} {
		t.Run(how, func(t *testing.T) {
			f := &nameDB{newTLSDB(t), context.Background()}
			host, key := f.host("web")
			wide := f.auth(f.projectWideCredential())

			// The agents of the host. "once" shows the key one time; the rows made here
			// were linked before host_bound was recorded.
			enrolled := f.auth(enrollTestCredential(t, f.repo, f.project, host, key, "waf", "enrolled@waf"))
			bound := map[string]string{"enrolled@waf": f.wantHello("enrolled", enrolled, "waf", "enrolled@waf", "", "")}
			f.wantHello("once", wide, "waf", "once@waf", "", "")
			bound["once@waf"] = f.wantHello("once", wide, "waf", "once@waf", key, "")
			f.wantHello("once, no key", wide, "waf", "once@waf", "", bound["once@waf"])
			bound["before@waf"] = f.row(host, "waf", "before@waf")
			f.wantHello("before", wide, "waf", "before@waf", key, bound["before@waf"])
			bound["new@ebpf"] = f.wantHello("new with the key", wide, "host", "new@ebpf", key, "")
			bound["http@ebpf"] = f.row(host, "host", "http@ebpf")
			if id, err := f.repo.EBPF.HostAgentForHostKey(f.ctx, host, f.user, f.project, "http@ebpf"); err != nil || id != bound["http@ebpf"] {
				t.Fatalf("telemetry: agent %q, %v", id, err)
			}
			for name, id := range bound {
				f.wantHost(name, id, host, true)
			}
			f.exec(`UPDATE agents SET hostname = 'machine' WHERE id = $1`, bound["enrolled@waf"])

			// Another server reports the hostname "machine" as well; each agent is linked in another way.
			others := map[string]string{
				"hello@waf": f.wantHello("linked at the first Hello", wide, "waf", "hello@waf", "", ""),
				"again@waf": f.row("", "waf", "again@waf"),
				"info@waf":  f.row("", "waf", "info@waf"),
				"early@waf": f.row(host, "waf", "early@waf"),
			}
			f.wantHello("linked at a later Hello", wide, "waf", "again@waf", "", others["again@waf"])
			f.s.storeAgentHostInfo(f.project, others["info@waf"], "waf", []byte(`{"hostname":"machine"}`))
			waitUntil(t, "the link", func() bool { return f.repo.EBPF.GetAgentHostID(f.ctx, others["again@waf"]) == host })
			apps := map[string]string{}
			for name, id := range others {
				f.wantHost(name, id, host, false)
				apps[name] = f.app(id)
			}
			// The hostname is the name of the host here, and the agent has no link yet.
			others["name@waf"] = f.row("", "waf", "name@waf")
			f.exec(`UPDATE agents SET hostname = 'web' WHERE id = $1`, others["name@waf"])
			apps["name@waf"] = f.app(others["name@waf"])

			ids, err := f.repo.EBPF.BoundAgentIDs(f.ctx, f.project, host)
			if err != nil || len(ids) != len(bound) {
				t.Fatalf("agents whose streams end: %v, %v; want %v", ids, err, bound)
			}
			if err := f.remove(how, host); err != nil {
				t.Fatal(err)
			}

			for name, id := range others {
				f.s.ForgetAgent(id)
				f.wantHost(name+" after the "+how, id, "", false)
				f.wantHello(name+" after the "+how, wide, "waf", name, "", id)
				f.wantBundle(name+" after the "+how, name, apps[name])
			}
			for name, id := range bound {
				f.s.ForgetAgent(id)
				if how == "delete" {
					if n := f.count(name); n != 0 {
						t.Errorf("%s: %d rows after the delete", name, n)
					}
					continue
				}
				ctx, kind := wide, "waf"
				if name == "enrolled@waf" {
					ctx = enrolled
				}
				if name == "new@ebpf" || name == "http@ebpf" {
					kind = "host"
				}
				f.wantRefused(name+" after the revoke", ctx, kind, name, "")
				f.wantRefused(name+" with the key after the revoke", ctx, kind, name, key)
			}
			// The agent that stays can be deleted by itself.
			if err := f.repo.EBPF.DeleteAgent(f.ctx, f.project, others["hello@waf"]); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// An agent that is only linked to the host and has the name of another agent has no place without the
// host: a revoke leaves it as it is and a delete waits until one of the two is gone.
func TestDBHostRemovalWithASharedAgentName(t *testing.T) {
	f := &nameDB{newTLSDB(t), context.Background()}
	wide := f.auth(f.projectWideCredential())
	for _, how := range []string{"revoke", "delete"} {
		name := how + "@waf"
		host, _ := f.host(how)
		linked := f.row(host, "waf", name)
		app := f.app(linked)
		other := f.row("", "host", name)
		if how == "revoke" {
			if err := f.remove(how, host); err != nil {
				t.Fatal(err)
			}
			f.wantHello("linked agent after the revoke", wide, "waf", name, "", linked)
			f.wantBundle("linked agent after the revoke", name, app)
		}
		if err := f.remove("delete", host); !isShared(err, name) {
			t.Fatalf("delete with a shared name: %v", err)
		}
		f.wantHost("linked agent of the host that stays", linked, host, false)
		if err := f.repo.EBPF.DeleteAgent(f.ctx, f.project, other); err != nil {
			t.Fatal(err)
		}
		if err := f.remove("delete", host); err != nil {
			t.Fatal(err)
		}
		f.wantHello("linked agent after the delete", wide, "waf", name, "", linked)
		f.wantBundle("linked agent after the delete", name, app)
	}
	// Both of the name are linked to the host: one leaves it, the other stops the delete.
	host, _ := f.host("both")
	f.row(host, "waf", "both")
	f.row(host, "host", "both")
	if err := f.remove("delete", host); !isShared(err, "both") {
		t.Fatalf("delete with two agents of a name: %v", err)
	}
	if n := f.count("both"); n != 2 {
		t.Fatalf("%d agents left, want 2", n)
	}
}

// An agent that its hostname linked to a host is not an agent of the host key: neither telemetry nor
// enrollment takes its row.
func TestDBHostKeyLeavesAnAgentLinkedByHostname(t *testing.T) {
	f := &nameDB{newTLSDB(t), context.Background()}
	host, key := f.host("machine")
	wide := f.auth(f.projectWideCredential())
	agent := f.wantHello("host agent", wide, "host", "linked@ebpf", "", "")
	waf := f.wantHello("WAF agent", wide, "waf", "linked@waf", "", "")
	f.wantHost("host agent", agent, host, false)
	f.wantHost("WAF agent", waf, host, false)

	if id, err := f.repo.EBPF.HostAgentForHostKey(f.ctx, host, f.user, f.project, "linked@ebpf"); !errors.Is(err, domain.ErrEnrollAgentNameTaken) {
		t.Fatalf("telemetry: agent %q, %v", id, err)
	}
	enrolled := f.auth(enrollTestCredential(t, f.repo, f.project, host, key, "waf", "free@waf"))
	f.wantHello("enrolled agent", enrolled, "waf", "free@waf", "", "")
	if err := f.enrollment(host, key, "linked@waf"); !errors.Is(err, domain.ErrEnrollAgentNameTaken) {
		t.Fatalf("enrollment: %v", err)
	}
	f.wantHost("WAF agent", waf, host, false)
}

// Agents that were linked before host_bound was recorded: the next Hello says which of them use the host key.
func TestDBHelloSettlesAnOldLink(t *testing.T) {
	f := &nameDB{newTLSDB(t), context.Background()}
	host, oldKey := f.host("machine")
	wide := f.auth(f.projectWideCredential())

	// Without the key: another server's agent, for enrollment and for telemetry.
	waf, ebpf := f.row(host, "waf", "plain@waf"), f.row(host, "host", "plain@ebpf")
	f.wantHello("WAF agent without the key", wide, "waf", "plain@waf", "", waf)
	f.wantHello("host agent without the key", wide, "host", "plain@ebpf", "", ebpf)
	if err := f.enrollment(host, oldKey, "plain@waf"); !errors.Is(err, domain.ErrEnrollAgentNameTaken) {
		t.Fatalf("enrollment: %v", err)
	}
	if id, err := f.repo.EBPF.HostAgentForHostKey(f.ctx, host, f.user, f.project, "plain@ebpf"); !errors.Is(err, domain.ErrEnrollAgentNameTaken) {
		t.Fatalf("telemetry: agent %q, %v", id, err)
	}

	// The key, also the previous one right after a rotation, binds the agent; a Hello without it changes nothing then.
	key, _, err := f.repo.Host.RotateKey(f.ctx, f.project, host)
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string]string{"new@waf": key, "previous@waf": oldKey} {
		id := f.row(host, "waf", name)
		f.wantHello(name, wide, "waf", name, k, id)
		f.wantHello(name+" without the key", wide, "waf", name, "", id)
		// A Hello with the key came between the read of the row and this write.
		if err := f.repo.EBPF.MarkAgentLinked(f.ctx, f.project, id, name); err != nil {
			t.Fatal(err)
		}
		f.wantHost(name, id, host, true)
	}

	// The old process of an agent that is enrolled already does not take the row from it.
	id := f.row(host, "waf", "moving@waf")
	enrolled := f.auth(enrollTestCredential(t, f.repo, f.project, host, key, "waf", "moving@waf"))
	f.wantHello("old process", wide, "waf", "moving@waf", "", id)
	f.wantHello("enrolled process", enrolled, "waf", "moving@waf", "", id)
	f.wantHost("moving@waf", id, host, true)

	// A revoked host keeps its agents out.
	gone, _ := f.host("gone")
	id = f.row(gone, "waf", "gone@waf")
	f.exec(`UPDATE hosts SET revoked_at = NOW(), status = 'revoked' WHERE id = $1`, gone)
	for range 2 {
		f.wantRefused("agent of a host revoked before", wide, "waf", "gone@waf", "")
		// The revoke came between the check of the host and this write.
		if err := f.repo.EBPF.MarkAgentLinked(f.ctx, f.project, id, "gone@waf"); err != nil {
			t.Fatal(err)
		}
	}
}

// An agent on a project-wide credential moves to an enrolled certificate under its name, with its
// applications, after it has shown the host key once.
func TestDBAgentMovesToAnEnrolledCertificate(t *testing.T) {
	f := &nameDB{newTLSDB(t), context.Background()}
	host, key := f.host("machine")
	wide := f.auth(f.projectWideCredential())
	for name, linkedTo := range map[string]string{"linked@waf": host, "alone@waf": ""} {
		id := f.row(linkedTo, "waf", name)
		f.exec(`UPDATE agents SET host_bound = false WHERE id = $1 AND host_id IS NOT NULL`, id)
		app := f.app(id)
		if err := f.enrollment(host, key, name); !errors.Is(err, domain.ErrEnrollAgentNameTaken) {
			t.Fatalf("%s: enrollment before the key was shown: %v", name, err)
		}
		f.wantHello(name+" with the key", wide, "waf", name, key, id)
		enrolled := f.auth(enrollTestCredential(t, f.repo, f.project, host, key, "waf", name))
		f.wantHello(name+" enrolled", enrolled, "waf", name, "", id)
		f.wantHost(name, id, host, true)
		f.wantBundle(name+" enrolled", name, app)
	}
}

// A host agent gets the rules of its host, so the hostname that other agents report links none; the
// name of the host does, before a reported hostname, and the older host before a newer one.
func TestDBHostnameLink(t *testing.T) {
	f := &nameDB{newTLSDB(t), context.Background()}
	older, _ := f.host("older")
	named, _ := f.host("named")
	reports, _ := f.host("reports")
	later, _ := f.host("later")
	f.exec(`UPDATE hosts SET host_info = '{"hostname":"named"}' WHERE id = $1`, older)
	f.exec(`UPDATE agents SET hostname = 'os' WHERE id = $1`, f.row(older, "waf", "sibling@waf"))
	f.exec(`UPDATE hosts SET host_info = '{"hostname":"os"}' WHERE id IN ($1, $2)`, reports, later)
	for _, tt := range []struct{ hostname, kind, want string }{
		{"os", "waf", reports},
		{"os", "host", ""},
		{"named", "waf", named},
		{"named", "host", named},
		{"nobody", "waf", ""},
	} {
		id := f.row("", tt.kind, tt.hostname+"@"+tt.kind)
		f.s.linkAgentByName(f.ctx, f.project, id, tt.kind, tt.hostname)
		if got := f.repo.EBPF.GetAgentHostID(f.ctx, id); got != tt.want {
			t.Errorf("%s agent with the hostname %s is linked to %q, want %q", tt.kind, tt.hostname, got, tt.want)
		}
	}
}
