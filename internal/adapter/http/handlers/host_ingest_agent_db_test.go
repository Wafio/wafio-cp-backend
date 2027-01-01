package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/apicontract"
	"github.com/wafio/wafio-cp-backend/internal/testutil/dbfixture"
)

// agentNames is a project with the enrollment and the telemetry endpoint.
type agentNames struct {
	t             *testing.T
	repo          *repository.Repository
	app           *fiber.App
	project, user string
}

func newAgentNames(t *testing.T) *agentNames {
	t.Helper()
	repo := enrollDB(t)
	f := &agentNames{t: t, repo: repo, app: enrollApp(repo, nil)}
	f.project, f.user = dbfixture.SeedProject(t, repo.DB)
	h := &HostIngestHandler{Repo: repo}
	f.app.Post("/api/internal/host/ingest", h.RequireAgentKey(), h.Ingest)
	return f
}

func (f *agentNames) host(name string) (id, key string) {
	f.t.Helper()
	h, key, err := f.repo.Host.Create(context.Background(), f.user, f.project, name, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return h.ID, key
}

// report sends a telemetry batch and returns the status and the code of the answer.
func (f *agentNames) report(key, name string) (int, string) {
	f.t.Helper()
	req := httptest.NewRequest("POST", "/api/internal/host/ingest", strings.NewReader(`{"host_info":{"hostname":"x"}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Wafio-Host-Key", key)
	if name != "" {
		req.Header.Set("X-Wafio-Agent-Name", name)
	}
	resp, err := apicontract.FiberTest(f.t, f.app, req, -1)
	if err != nil {
		f.t.Error(err)
		return 0, ""
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	var body struct{ Code string }
	_ = json.Unmarshal(data, &body)
	return resp.StatusCode, body.Code
}

func (f *agentNames) want(what string, key, name string, status int, code string) {
	f.t.Helper()
	if s, c := f.report(key, name); s != status || c != code {
		f.t.Fatalf("%s: %d %q, want %d %q", what, s, c, status, code)
	}
}

func (f *agentNames) enroll(key, kind, name string) enrollReply {
	f.t.Helper()
	csr, _ := testCSR(f.t, nil)
	return postEnroll(f.t, f.app, key, map[string]string{"csr_pem": csr, "agent_kind": kind, "agent_name": name})
}

func (f *agentNames) rows(name string) (n int) {
	f.t.Helper()
	if err := f.repo.DB.QueryRow(context.Background(),
		`SELECT count(*) FROM agents WHERE project_id = $1 AND name = $2 AND deleted_at IS NULL`, f.project, name).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

func (f *agentNames) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.repo.DB.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatal(err)
	}
}

// An agent name belongs to one host of a project: the telemetry of a host
// registers an agent only under a name no other agent has.
func TestDBHostTelemetryRegistersOnlyFreeNames(t *testing.T) {
	f := newAgentNames(t)
	ctx := context.Background()
	hostA, keyA := f.host("names-a")
	hostB, keyB := f.host("names-b")

	for _, a := range [][2]string{{"host", "names-a@ebpf"}, {"waf", "names-a@waf"}} {
		if _, err := f.repo.EBPF.UpsertAgentForHost(ctx, hostA, f.user, f.project, a[0], a[1]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.repo.EBPF.UpsertUnattachedAgent(ctx, f.project, "lonely@waf", "waf"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.repo.EBPF.UpsertAgentForHost(ctx, hostB, f.user, f.project, "waf", "names-b@waf"); err != nil {
		t.Fatal(err)
	}
	if r := f.enroll(keyA, "waf", "enrolled@waf"); r.status != fiber.StatusCreated {
		t.Fatalf("enroll: %d %v", r.status, r.body)
	}
	for name, rows := range map[string]int{
		"names-a@ebpf": 1, // a host agent of another host
		"names-a@waf":  1, // a WAF agent of another host
		"lonely@waf":   1, // an agent without a host
		"names-b@waf":  1, // the WAF agent of this host
		"enrolled@waf": 0, // enrolled on another host, not connected yet
	} {
		f.want(name, keyB, name, fiber.StatusConflict, "AGENT_NAME_TAKEN")
		if n := f.rows(name); n != rows {
			t.Fatalf("%s: %d agents, want %d", name, n, rows)
		}
	}

	// The default name, and an agent that was enrolled on this host.
	f.want("default name", keyB, "", fiber.StatusNoContent, "")
	if n := f.rows("names-b@ebpf"); n != 1 {
		t.Fatalf("default name: %d agents, want 1", n)
	}
	f.want("own name again", keyB, "names-b@ebpf", fiber.StatusNoContent, "")
	if r := f.enroll(keyB, "host", "names-b@ebpf"); r.status != fiber.StatusCreated {
		t.Fatalf("enroll the agent that reports already: %d %v", r.status, r.body)
	}
	f.want("own enrolled name", keyB, "names-b@ebpf", fiber.StatusNoContent, "")

	// A row that exists goes on, also beside another one of its name.
	f.exec(`INSERT INTO agents(user_id,project_id,host_id,name,kind) VALUES($1,$2,$3,'names-a@ebpf','host')`, f.user, f.project, hostB)
	f.want("existing row", keyB, "names-a@ebpf", fiber.StatusNoContent, "")
	f.want("existing row of the other host", keyA, "names-a@ebpf", fiber.StatusNoContent, "")

	// The name of a deleted agent is free.
	f.exec(`UPDATE agents SET deleted_at = NOW() WHERE project_id = $1 AND name = 'lonely@waf'`, f.project)
	f.want("name of a deleted agent", keyB, "lonely@waf", fiber.StatusNoContent, "")
}

// The dashboard registers an agent only under a free name too.
func TestDBRegisterAgentRefusesATakenName(t *testing.T) {
	f := newAgentNames(t)
	_, key := f.host("reg-a")
	f.want("host agent", key, "reg-a@ebpf", fiber.StatusNoContent, "")
	f.exec(`UPDATE projects SET description = '' WHERE id = $1`, f.project)
	h := &HostPolicyHandler{Repo: f.repo}
	f.app.Post("/api/projects/:id/host/agents", func(c fiber.Ctx) error { c.Locals("user_id", f.user); return c.Next() }, h.RegisterAgent)
	for name, want := range map[string]int{"reg-a@ebpf": fiber.StatusConflict, "reg-b@ebpf": fiber.StatusCreated} {
		req := httptest.NewRequest("POST", "/api/projects/"+f.project+"/host/agents", strings.NewReader(`{"name":"`+name+`"}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := f.app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want || f.rows(name) != 1 {
			t.Fatalf("%s: %d with %d rows, want %d with 1", name, resp.StatusCode, f.rows(name), want)
		}
	}
}

// Telemetry refused for its agent name is in the audit log once per host and
// reason, however often the agent repeats it.
func TestDBHostTelemetryRefusalIsAudited(t *testing.T) {
	f := newAgentNames(t)
	_, keyA := f.host("audit-a")
	hostB, keyB := f.host("audit-b")
	f.want("host agent", keyA, "audit-a@ebpf", fiber.StatusNoContent, "")
	for range 3 {
		f.want("name of another agent", keyB, "audit-a@ebpf", fiber.StatusConflict, "AGENT_NAME_TAKEN")
	}
	for i := range 4 {
		f.want("under the limit", keyB, fmt.Sprintf("audit-b-%d", i), fiber.StatusNoContent, "")
	}
	f.want("over the limit", keyB, "audit-b-over", fiber.StatusBadRequest, "AGENT_LIMIT_REACHED")

	var got string
	if err := f.repo.DB.QueryRow(context.Background(), `
		SELECT string_agg(target_id || ' ' || target_name || ' ' || (metadata->>'reason'), ',' ORDER BY metadata->>'reason')
		FROM agent_audit WHERE project_id = $1 AND action = 'agent.rejected' AND ip IS NOT NULL`, f.project).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := hostB + " audit-b agent_limit," + hostB + " audit-b agent_name_taken"; got != want {
		t.Fatalf("audit rows %q, want %q", got, want)
	}
}

// A host key registers at most as many host agents as a host may enroll. WAF
// agents on the host do not count, and agents that exist go on.
func TestDBHostTelemetryAgentLimit(t *testing.T) {
	f := newAgentNames(t)
	ctx := context.Background()
	host, key := f.host("limit-a")
	for i := range 6 {
		if _, err := f.repo.EBPF.UpsertAgentForHost(ctx, host, f.user, f.project, "waf", fmt.Sprintf("limit-%d@waf", i)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 4 {
		f.want("under the limit", key, fmt.Sprintf("limit-%d", i), fiber.StatusNoContent, "")
	}
	f.want("over the limit", key, "limit-4", fiber.StatusBadRequest, "AGENT_LIMIT_REACHED")
	f.want("existing agent", key, "limit-0", fiber.StatusNoContent, "")
	_, other := f.host("limit-b")
	f.want("another host", other, "limit-4", fiber.StatusNoContent, "")
}

// Two hosts that ask for one name at the same moment, by telemetry or by
// enrollment: exactly one gets it.
func TestDBAgentNameRace(t *testing.T) {
	f := newAgentNames(t)
	for round := range 12 {
		_, keyB := f.host(fmt.Sprintf("race-names-b%d", round))
		_, keyC := f.host(fmt.Sprintf("race-names-c%d", round))
		name := fmt.Sprintf("race-%d", round)
		results := make(chan string, 2)
		go func() {
			s, c := f.report(keyB, name)
			results <- fmt.Sprintf("%d %s", s, c)
		}()
		go func() {
			if round%2 == 0 {
				s, c := f.report(keyC, name)
				results <- fmt.Sprintf("%d %s", s, c)
				return
			}
			var r enrollReply
			defer func() { results <- fmt.Sprintf("%d %v", r.status, r.body["code"]) }()
			r = f.enroll(keyC, "host", name)
		}()
		won := 0
		for range 2 {
			switch r := <-results; r {
			case "204 ", "201 <nil>":
				won++
			case "409 AGENT_NAME_TAKEN":
			default:
				t.Fatalf("round %d: %s", round, r)
			}
		}
		if won != 1 {
			t.Fatalf("round %d: %d hosts got the name, want 1", round, won)
		}
	}
}

// A server that replaces another one gets the agent names of the old host once
// that is revoked or deleted, and is told so before.
func TestDBReplacedHostTakesOverTheNames(t *testing.T) {
	f := newAgentNames(t)
	ctx := context.Background()
	for _, how := range []string{"revoke", "delete"} {
		name := how + "@ebpf"
		oldID, oldKey := f.host("old-" + how)
		if r := f.enroll(oldKey, "host", name); r.status != fiber.StatusCreated {
			t.Fatalf("%s: enroll the old host: %d %v", how, r.status, r.body)
		}
		f.want("old host", oldKey, name, fiber.StatusNoContent, "")

		_, newKey := f.host("new-" + how)
		f.want(how+": telemetry while the old host is there", newKey, name, fiber.StatusConflict, "AGENT_NAME_TAKEN")
		r := f.enroll(newKey, "host", name)
		if msg, _ := r.body["error"].(string); r.status != fiber.StatusConflict || r.body["code"] != "AGENT_NAME_TAKEN" ||
			!strings.Contains(msg, "revoke or delete the old host") {
			t.Fatalf("%s: enroll while the old host is there: %d %v", how, r.status, r.body)
		}

		remove := f.repo.Host.RevokeWithCredentials
		if how == "delete" {
			remove = f.repo.Host.DeleteWithCredentials
		}
		if _, err := remove(ctx, f.project, oldID, nil); err != nil {
			t.Fatal(err)
		}
		if r := f.enroll(newKey, "host", name); r.status != fiber.StatusCreated {
			t.Fatalf("%s: enroll after the old host is gone: %d %v", how, r.status, r.body)
		}
		f.want(how+": telemetry after the old host is gone", newKey, name, fiber.StatusNoContent, "")
		f.want(how+": key of the old host", oldKey, name, fiber.StatusUnauthorized, "AGENT_AUTH_FAILED")
	}
}
