package httpadapter

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/gofiber/fiber/v3"

	"github.com/wafio/wafio-cp-backend/internal/adapter/repository"
	"github.com/wafio/wafio-cp-backend/internal/agentserver"
)

// reports stores the host information a heartbeat of the agent carried.
func (m *maintenanceFixture) reports(t *testing.T, hostInfo string) {
	t.Helper()
	row := repository.AgentHostInfoRow{Raw: []byte(hostInfo)}
	if err := m.repo.EBPF.UpdateAgentHostInfo(context.Background(), m.project, m.agentID, row); err != nil {
		t.Fatal(err)
	}
}

// bundleLimit returns max_connections of the agent's bundle, "" when the bundle has none.
func (m *maintenanceFixture) bundleLimit(t *testing.T) string {
	t.Helper()
	raw, _, err := agentserver.NewProjectBundleLoaderWithGoodBot(m.repo, nil).LoadBundle(context.Background(), m.project, m.agentName)
	if err != nil {
		t.Fatal(err)
	}
	var bundle map[string]json.RawMessage
	if err := json.Unmarshal(raw, &bundle); err != nil {
		t.Fatalf("bundle %s: %v", raw, err)
	}
	return string(bundle["max_connections"])
}

// storedLimit checks max_connections in the answers the agent pages load.
func (m *maintenanceFixture) storedLimit(t *testing.T, want any) {
	t.Helper()
	one := call(t, m.app, http.MethodGet, "/api/fleet/agents/"+m.agentID, m.tokens["viewer"], nil)
	wantStatus(t, "read the agent", one, fiber.StatusOK, "")
	if got, has := one.body["max_connections"]; !has || got != want {
		t.Errorf("GET /api/fleet/agents/:id max_connections = %v (present %v), want %v", got, has, want)
	}
	list := call(t, m.app, http.MethodGet, "/api/fleet/agents?project="+m.project, m.tokens["viewer"], nil)
	wantStatus(t, "list the agents", list, fiber.StatusOK, "")
	agents, _ := list.body["agents"].([]any)
	for _, a := range agents {
		if agent, _ := a.(map[string]any); agent["id"] == m.agentID {
			if got, has := agent["max_connections"]; !has || got != want {
				t.Errorf("fleet list max_connections = %v (present %v), want %v", got, has, want)
			}
			return
		}
	}
	t.Errorf("the agent is not in %s", list.raw)
}

// audited counts the audit rows of the agent with exactly this metadata.
func (m *maintenanceFixture) audited(t *testing.T, metadata string) int {
	t.Helper()
	var n int
	if err := m.repo.DB.QueryRow(context.Background(), `SELECT count(*) FROM agent_audit
		 WHERE project_id = $1 AND action = 'waf.connection_limit_updated' AND target_id = $2 AND metadata = $3::jsonb`,
		m.project, m.agentID, metadata).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func connectionLimitURL(project, agentID string) string {
	return "/api/projects/" + project + "/agents/" + agentID + "/connection-limit"
}

func TestDBConnectionLimitSetAndReturnedToAutomatic(t *testing.T) {
	m := newMaintenanceFixture(t)
	url := connectionLimitURL(m.project, m.agentID)
	m.storedLimit(t, nil)
	if got := m.bundleLimit(t); got != "" {
		t.Errorf("a bundle without a number has max_connections %s", got)
	}

	// An agent that never reported is let through, and nothing is known about its memory.
	before := m.generation(t)
	r := call(t, m.app, http.MethodPut, url, m.tokens["memberA"], map[string]any{"max_connections": 12000})
	wantStatus(t, "member sets a number", r, fiber.StatusOK, "")
	if r.body["max_connections"] != float64(12000) || r.body["exceeds_memory"] != false || r.body["automatic"] != nil {
		t.Errorf("answer %s", r.raw)
	}
	if got := m.bundleLimit(t); got != "12000" {
		t.Errorf("bundle max_connections = %q, want 12000", got)
	}
	if after := m.generation(t); after <= before {
		t.Errorf("generation %d after %d, want higher", after, before)
	}
	m.storedLimit(t, float64(12000))

	m.reports(t, `{"connection_limit":{"limit":8000,"automatic":8000,"memory_bytes":2077000000,"closed_total":0,"full_at":0}}`)
	r = call(t, m.app, http.MethodPut, url, m.tokens["owner"], map[string]any{"max_connections": 9000})
	wantStatus(t, "owner sets more than fits", r, fiber.StatusOK, "")
	if r.body["exceeds_memory"] != true || r.body["automatic"] != float64(8000) {
		t.Errorf("answer %s", r.raw)
	}
	r = call(t, m.app, http.MethodPut, url, m.tokens["owner"], map[string]any{"max_connections": 8000})
	if r.body["exceeds_memory"] != false {
		t.Errorf("the automatic number itself fits: %s", r.raw)
	}

	before = m.generation(t)
	r = call(t, m.app, http.MethodPut, url, m.tokens["owner"], map[string]any{"max_connections": nil})
	wantStatus(t, "back to automatic", r, fiber.StatusOK, "")
	if r.body["max_connections"] != nil || r.body["exceeds_memory"] != false {
		t.Errorf("answer %s", r.raw)
	}
	if got := m.bundleLimit(t); got != "" || m.generation(t) <= before {
		t.Errorf("bundle max_connections = %q after null", got)
	}
	m.storedLimit(t, nil)

	for _, metadata := range []string{`{"from":null,"to":12000}`, `{"from":12000,"to":9000}`, `{"from":8000,"to":null}`} {
		if n := m.audited(t, metadata); n != 1 {
			t.Errorf("%d audit rows %s, want 1", n, metadata)
		}
	}
}

func TestDBConnectionLimitRefusals(t *testing.T) {
	m := newMaintenanceFixture(t)
	url := connectionLimitURL(m.project, m.agentID)
	owner := m.tokens["owner"]

	for _, body := range []string{
		`{}`, `{"max_connection":2000}`, `[2000]`, `{"max_connections":999}`, `{"max_connections":262145}`,
		`{"max_connections":0}`, `{"max_connections":-2000}`, `{"max_connections":2000.5}`,
		`{"max_connections":"2000"}`, `{"max_connections":true}`, `{"max_connections":{}}`,
	} {
		r := call(t, m.app, http.MethodPut, url, owner, json.RawMessage(body))
		wantStatus(t, body, r, fiber.StatusBadRequest, "INVALID_CONNECTION_LIMIT")
		if r.body["min"] != float64(1000) || r.body["max"] != float64(262144) {
			t.Errorf("%s: %s", body, r.raw)
		}
	}
	for _, limit := range []int{1000, 262144} {
		r := call(t, m.app, http.MethodPut, url, owner, map[string]any{"max_connections": limit})
		wantStatus(t, "the end of the range", r, fiber.StatusOK, "")
	}
	call(t, m.app, http.MethodPut, url, owner, map[string]any{"max_connections": nil})

	body := map[string]any{"max_connections": 5000}
	before := m.generation(t)
	wantStatus(t, "viewer", call(t, m.app, http.MethodPut, url, m.tokens["viewer"], body), fiber.StatusForbidden, "")
	wantStatus(t, "outsider", call(t, m.app, http.MethodPut, url, m.tokens["outsider"], body), fiber.StatusNotFound, "")
	wantStatus(t, "agent of another project", call(t, m.app, http.MethodPut,
		connectionLimitURL(m.other, m.agentID), m.tokens["memberB"], body), fiber.StatusNotFound, "AGENT_NOT_FOUND")
	host := m.registerAgent(t, "owner", "host-"+m.agentName, "host")
	wantStatus(t, "host agent", call(t, m.app, http.MethodPut, connectionLimitURL(m.project, host), owner, body),
		fiber.StatusNotFound, "AGENT_NOT_FOUND")
	wantStatus(t, "no such id", call(t, m.app, http.MethodPut, connectionLimitURL(m.project, "x"), owner, body),
		fiber.StatusNotFound, "AGENT_NOT_FOUND")

	m.reports(t, `{"agent_kind":"waf","siem_delivery":{}}`)
	wantStatus(t, "too old agent", call(t, m.app, http.MethodPut, url, owner, body), fiber.StatusConflict, "AGENT_TOO_OLD")

	if got := m.bundleLimit(t); got != "" || m.generation(t) != before {
		t.Errorf("a refused save changed the bundle: %q", got)
	}
	if n := m.audited(t, `{"from":null,"to":5000}`); n != 0 {
		t.Errorf("%d audit rows for refused saves", n)
	}
}
